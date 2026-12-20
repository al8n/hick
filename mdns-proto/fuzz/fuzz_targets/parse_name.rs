#![no_main]
use libfuzzer_sys::fuzz_target;
use mdns_proto::wire::NameRef;

fuzz_target!(|data: &[u8]| {
  if let Ok((name, _)) = NameRef::try_parse(data, 0) {
    // Walk labels to completion — termination MUST be guaranteed by
    // `NameLabels` (bounded pointer hops and expanded wire length), never
    // masked by `.take(...)`.
    for label in name.labels() {
      let _ = label;
    }
  }
});
