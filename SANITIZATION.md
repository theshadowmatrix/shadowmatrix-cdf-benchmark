# Public-package sanitization and retained provenance

Private-key material, Wazuh `client.keys`, dashboard credentials, generated PostgreSQL password files, `.vagrant` state, and session scratchpads are excluded from this package.

The synthetic strings containing words such as `password`, `secret`, or `credentials` are benchmark values or test cases rather than working credentials. Provisioning generates laboratory-only PostgreSQL passwords locally with restrictive permissions and does not print or package their values.

Some immutable execution records retain the operator path `/c/Users/Chris/...` because that path was present when the evidence and input-checksum records were created. It is retained as run provenance and is not a credential. Changing those measured-run files would invalidate their nested checksums.

Two host-side experiment scripts also retain `/c/Users/Chris/wazuh414-vagrant` as the historical default manager path. Reproduction on another host must set `MGRVG` explicitly; the README and runbook should be followed before execution. This portability issue does not alter the recorded results.

Documentation and non-evidence metadata in the original supplementary copy used `<HOST_USER_HOME>` where replacement did not affect run integrity. No alert, score, timestamp, trial classification, or experimental value was changed during packaging.

