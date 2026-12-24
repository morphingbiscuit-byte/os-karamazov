//! Intrusion detection and prevention for small routers.
//!
//! The program `karamazov-ipsd` hands over the first packets of each connection. This crate puts TCP data in order,
//! takes HTTP requests, server names and DNS questions apart, compares them with rules written in a subset of the
//! Suricata rule language, and says for each packet whether it may pass.
//!
//! Everything here reads data that an attacker controls, so there is no `unsafe` code, and every buffer, table and
//! search has a fixed limit.
#![forbid(unsafe_code)]

pub mod engine;
pub mod http;
pub mod packet;
pub mod regex;
pub mod rules;
pub mod search;

mod flows;
pub mod unpack;

#[cfg(test)]
mod tests;
