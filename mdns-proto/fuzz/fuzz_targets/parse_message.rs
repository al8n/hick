#![no_main]
use libfuzzer_sys::fuzz_target;
use mdns_proto::{
  __fuzz_internals::{write_canonical_rdata_as_sent, write_canonical_rdata_folded},
  wire::{MessageReader, NameRef, Rdata, Ref},
};

fn drain_name(name: &NameRef<'_>) {
  for label in name.labels() {
    let _ = label;
  }
}

fn inspect_record(rec: &Ref<'_>, scratch: &mut Vec<u8>) {
  drain_name(rec.name());
  if let Ok(rdata) = rec.rdata_view() {
    match rdata {
      Rdata::Ptr(p) => drain_name(p.target()),
      Rdata::Cname(c) => drain_name(c.target()),
      Rdata::Srv(s) => drain_name(s.target()),
      Rdata::Nsec(n) => {
        drain_name(n.next_name());
        let _ = n.type_bitmap_slice();
      }
      Rdata::Txt(t) => {
        for seg in t.segments() {
          let _ = seg;
        }
      }
      Rdata::A(a) => {
        let _ = a.addr();
      }
      Rdata::AAAA(a) => {
        let _ = a.addr();
      }
      Rdata::Other(raw) => {
        let _ = raw;
      }
      _ => {}
    }
  }
  scratch.clear();
  let _ = write_canonical_rdata_as_sent(rec, scratch);
  scratch.clear();
  let _ = write_canonical_rdata_folded(rec, scratch);
}

fuzz_target!(|data: &[u8]| {
  if let Ok(reader) = MessageReader::try_parse(data) {
    let mut scratch = Vec::new();
    for q in reader.questions() {
      if let Ok(q) = q {
        drain_name(q.qname());
        let _ = (q.qtype(), q.qclass(), q.unicast_response_requested());
      }
    }
    for r in reader.answers() {
      if let Ok(rec) = r {
        inspect_record(&rec, &mut scratch);
      }
    }
    for r in reader.authority() {
      if let Ok(rec) = r {
        inspect_record(&rec, &mut scratch);
      }
    }
    for r in reader.additional() {
      if let Ok(rec) = r {
        inspect_record(&rec, &mut scratch);
      }
    }
  }
});
