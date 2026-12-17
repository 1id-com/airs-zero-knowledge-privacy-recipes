"""The limits that keep a public sandbox usable when somebody leans on it (decision F48; tested by gate C4.6): a count of requests per client address in a sliding window, and a bound on the
requests that are being handled at the same moment.

The service runs behind nginx on the same computer. The address that matters is the client's, which nginx puts in the header X-Real-IP; that header is believed ONLY when the connection comes
from this computer itself (a client that could reach the service directly could write any header it likes).

Nothing here is a defence against a determined attacker (that is the job of the operating system, the firewall and nginx); it is what stops an honest script that loops by mistake.
"""
from __future__ import annotations

import collections
import ipaddress
import threading
import time
from typing import Any, Callable, Deque, Mapping, Sequence

ADDRESSES_WHOSE_FORWARDING_HEADER_IS_BELIEVED = ("127.0.0.1", "::1")


class SlidingWindowCounterOfRequestsPerClientAddress:
  """Allows at most `maximum_requests_in_the_window` requests per address in any window of `window_in_seconds`; refused requests are not counted. Remembers at most
  `maximum_number_of_addresses_remembered` addresses (the oldest addresses are forgotten first), so its memory is bounded."""

  def __init__(self, maximum_requests_in_the_window: int, window_in_seconds: float, clock_returning_unix_seconds: Callable[[], float] = time.time,
               maximum_number_of_addresses_remembered: int = 20000):
    self._maximum_requests_in_the_window = maximum_requests_in_the_window
    self._window_in_seconds = window_in_seconds
    self._clock = clock_returning_unix_seconds
    self._maximum_number_of_addresses_remembered = maximum_number_of_addresses_remembered
    self._times_of_the_counted_requests_by_address: "collections.OrderedDict[str, Deque[float]]" = collections.OrderedDict()
    self._lock = threading.Lock()

  def this_request_is_allowed_and_is_counted(self, client_address_text: str) -> bool:
    now = self._clock()
    with self._lock:
      times = self._times_of_the_counted_requests_by_address.get(client_address_text)
      if times is None:
        times = collections.deque()
        self._times_of_the_counted_requests_by_address[client_address_text] = times
        while len(self._times_of_the_counted_requests_by_address) > self._maximum_number_of_addresses_remembered:
          self._times_of_the_counted_requests_by_address.popitem(last=False)
      else:
        self._times_of_the_counted_requests_by_address.move_to_end(client_address_text)
      while times and times[0] <= now - self._window_in_seconds:
        times.popleft()
      if len(times) >= self._maximum_requests_in_the_window:
        return False
      times.append(now)
      return True

  def number_of_addresses_remembered(self) -> int:
    with self._lock:
      return len(self._times_of_the_counted_requests_by_address)


class BoundOnRequestsBeingHandledAtTheSameMoment:
  """`try_to_enter` is False when `maximum_requests_in_flight` requests are already being handled (the caller answers 503 at once instead of queueing); every True must be followed by `leave`."""

  def __init__(self, maximum_requests_in_flight: int):
    self._semaphore = threading.BoundedSemaphore(maximum_requests_in_flight)

  def try_to_enter(self) -> bool:
    return self._semaphore.acquire(blocking=False)

  def leave(self) -> None:
    self._semaphore.release()


def find_the_client_address_of_a_request(environ: Mapping[str, Any], addresses_whose_forwarding_header_is_believed: Sequence[str] = ADDRESSES_WHOSE_FORWARDING_HEADER_IS_BELIEVED) -> str:
  """The address of the connection, or - when that connection comes from this computer (nginx) and carries a well-formed X-Real-IP - the address nginx saw."""
  connection_address_text = str(environ.get("REMOTE_ADDR", "") or "unknown")
  if connection_address_text in addresses_whose_forwarding_header_is_believed:
    forwarded_address_text = str(environ.get("HTTP_X_REAL_IP", "")).strip()
    if forwarded_address_text:
      try:
        return str(ipaddress.ip_address(forwarded_address_text))
      except ValueError:
        return connection_address_text
  return connection_address_text
