"""Rule 2 of the draft: "a challenge is made for one session and one requested action and is accepted once, recorded in the same step as the decision".

A verifier calls `try_to_record_this_challenge_as_accepted_exactly_once` at the moment it decides to accept a presentation. Of any number of simultaneous callers
with the same challenge, exactly one gets True. The in-memory registry below is the reference implementation (one process); a deployment with several processes plugs in its
own `SingleUseChallengeRegistry` backed by a database table with a unique key on the challenge.
"""
from __future__ import annotations

import abc
import threading
import time
from collections import OrderedDict
from typing import Callable

from .protocol_conventions_and_encodings import decode_field_element_from_wire_text


class SingleUseChallengeRegistry(abc.ABC):
  @abc.abstractmethod
  def try_to_record_this_challenge_as_accepted_exactly_once(self, challenge_wire_text: str) -> bool:
    """True for the first caller with this challenge, False for every later caller. The check and the record are ONE atomic step."""
    raise NotImplementedError


class SingleUseChallengeRegistryHeldInProcessMemory(SingleUseChallengeRegistry):
  """Thread-safe registry in this process's memory. It remembers each accepted challenge for `remember_each_accepted_challenge_for_seconds` (a challenge that the
  relying party itself stops honouring after that time cannot be replayed anyway) and holds at most `maximum_remembered_challenges` (the oldest are forgotten first)."""

  def __init__(self, remember_each_accepted_challenge_for_seconds: int = 7 * 86400, maximum_remembered_challenges: int = 1000000,
               clock_returning_unix_seconds: Callable[[], float] = time.time):
    if not (type(remember_each_accepted_challenge_for_seconds) is int and remember_each_accepted_challenge_for_seconds > 0):
      raise ValueError("remember_each_accepted_challenge_for_seconds must be a positive integer")
    if not (type(maximum_remembered_challenges) is int and maximum_remembered_challenges > 0):
      raise ValueError("maximum_remembered_challenges must be a positive integer")
    self._remember_seconds = remember_each_accepted_challenge_for_seconds
    self._maximum_remembered = maximum_remembered_challenges
    self._clock = clock_returning_unix_seconds
    self._lock = threading.Lock()
    self._forget_at_unix_seconds_by_accepted_challenge: "OrderedDict[int, float]" = OrderedDict()

  def try_to_record_this_challenge_as_accepted_exactly_once(self, challenge_wire_text: str) -> bool:
    challenge_value = decode_field_element_from_wire_text(challenge_wire_text, "challenge")  # a malformed challenge is a programming error here, not a replay
    now = self._clock()
    with self._lock:
      self._forget_expired_and_excess_entries(now)
      if challenge_value in self._forget_at_unix_seconds_by_accepted_challenge:
        return False
      self._forget_at_unix_seconds_by_accepted_challenge[challenge_value] = now + self._remember_seconds
      return True

  def _forget_expired_and_excess_entries(self, now: float) -> None:
    while self._forget_at_unix_seconds_by_accepted_challenge:
      oldest_challenge, forget_at = next(iter(self._forget_at_unix_seconds_by_accepted_challenge.items()))
      if forget_at <= now or len(self._forget_at_unix_seconds_by_accepted_challenge) >= self._maximum_remembered:
        del self._forget_at_unix_seconds_by_accepted_challenge[oldest_challenge]
      else:
        break

  def number_of_challenges_currently_remembered(self) -> int:
    with self._lock:
      return len(self._forget_at_unix_seconds_by_accepted_challenge)


# One registry per process, used when a verifier is not given one: a safety net, so that the default behaviour already refuses a replayed challenge.
DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS = SingleUseChallengeRegistryHeldInProcessMemory()
