"""The reference service: the pieces that turn the two publishers of this library into ONE public SANDBOX service that a developer can test against over the internet (decision F45, gate C4.6).

It is a sandbox on purpose. Everything on it is a test: the Registrar that issues the access tokens has a signing key that is published, so anybody can enroll a test agent; the issuers of the
marks register their own public keys on the first visit. A verifier that trusts a list of this service learns nothing about any agent. What it is for: to let a library, a verifier or a
robot be tried against a real service (TLS, a real clock, other people's requests) before it is pointed at a real Registrar.

Modules:
  sandbox_registrar_with_a_published_signing_key  -- the sandbox Registrar (tokens for anybody; the key is public on purpose)
  sandbox_issuer_key_directory_in_sqlite          -- the issuers of the sandbox register their public keys here (first come, first served)
  request_limits_for_a_public_sandbox             -- per-address rate limits and a bound on requests in flight
  reference_service_wsgi_application              -- the one WSGI application that serves both publishers, the sandbox endpoints and the service description
  run_the_reference_service                       -- builds everything from a data directory and serves it (the command line the system service runs)
"""
