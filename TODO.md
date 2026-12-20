# TODO

## Request validation

- [ ] Validate outbound requests in `WireguardHandle::request()` because the
  packet layer cannot distinguish a request from a dump reply.
  `WG_CMD_GET_DEVICE` requires `NLM_F_DUMP` and exactly one of
  `WGDEVICE_A_IFINDEX` or
  `WGDEVICE_A_IFNAME`; `WG_CMD_SET_DEVICE` must not use `NLM_F_DUMP` and also
  requires exactly one selector. Count selectors with
  `WireguardMessage::interface_attribute_count()` so known attributes preserved
  as `Other(DefaultNla)` are included. Reject invalid messages with
  `ErrorKind::InvalidInput` before sending, and add unit tests for zero, one,
  and two selectors, raw known selectors, and dump/non-dump flags. Do not apply
  the GET request shape to replies: dump continuations may omit both selectors
  and the first reply normally contains both.
