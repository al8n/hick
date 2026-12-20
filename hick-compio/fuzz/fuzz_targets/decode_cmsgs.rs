#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  let truncated = data.first().is_some_and(|b| b & 1 != 0);
  let ctrl = data.get(1..).unwrap_or(&[]);
  hick_compio::__fuzz_internals::decode_unix_cmsgs(ctrl, truncated);
});
