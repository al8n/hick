use super::*;

#[test]
fn endpoint_config_builders_and_accessors() {
  let def = EndpointConfig::default();
  assert!(def.probe_unique_names());
  assert!(def.re_announce());
  let cfg = EndpointConfig::new()
    .with_probe_unique_names(false)
    .with_re_announce(false)
    .with_answer_questions(false)
    .with_populate_cache(false);
  assert!(!cfg.probe_unique_names());
  assert!(!cfg.re_announce());
  assert!(!cfg.answer_questions());
  assert!(!cfg.populate_cache());
}

#[test]
fn query_spec_with_qclass_and_unicast_overrides() {
  let q = QuerySpec::new(
    Name::try_from_str("_http._tcp.local.").unwrap(),
    ResourceType::Ptr,
  )
  .with_qclass(ResourceClass::Any)
  .with_unicast_response(true);
  assert_eq!(q.qclass(), ResourceClass::Any);
  assert!(q.unicast_response());
}
