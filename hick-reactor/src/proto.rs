//! Concrete type aliases for the `mdns-proto` state-machine stack used by the
//! async driver. Centralising them here keeps signatures elsewhere short.

use std::time::Instant as StdInstant;

use mdns_proto::{SlabPools, endpoint::Endpoint};
use rand::rngs::StdRng;

/// The concrete `mdns-proto::Endpoint` instantiation.
pub(crate) type ProtoEndpoint = Endpoint<StdInstant, StdRng, SlabPools>;
