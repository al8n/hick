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
  drain_name(&rec.name());
  if let Ok(rdata) = rec.rdata_view() {
    match rdata {
      Rdata::Ptr(p) => drain_name(&p.target()),
      Rdata::Cname(c) => drain_name(&c.target()),
      Rdata::Srv(s) => drain_name(&s.target()),
      Rdata::Nsec(n) => {
        drain_name(&n.next_domain());
        let _ = n.type_bitmap().as_bytes();
      }
      Rdata::Txt(t) => {
        for seg in t.segments() {
          let _ = seg;
        }
      }
      Rdata::A(a) => {
        let _ = a.addr();
      }
      Rdata::Aaaa(a) => {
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
      drain_name(&q.qname());
      let mc = q.mdns_class();
      let _ = (q.qtype(), mc.class(), mc.high_bit());
    }
    for rec in reader.answers() {
      inspect_record(&rec, &mut scratch);
    }
    for rec in reader.authority() {
      inspect_record(&rec, &mut scratch);
    }
    for rec in reader.additional() {
      inspect_record(&rec, &mut scratch);
    }
  }
});
