// SPDX-FileCopyrightText: 2026 Xose Pérez
// SPDX-License-Identifier: BSD-3-Clause
//
// A CUPS server for testing LoRa Basics Station packet forwarders.

//! A CUPS server for testing LoRa Basics Station packet forwarders.
//!
//! CUPS is Basic Station's configuration and update protocol. A gateway
//! posts what it has (its URIs, the CRCs of its credential sets, its model,
//! firmware version and signing keys), and the server answers with whatever
//! differs from the gateway's configuration: new URIs, new credentials, or a
//! signed firmware image.

pub mod answer;
pub mod auth;
pub mod config;
pub mod cred;
pub mod faults;
pub mod protocol;
pub mod server;
pub mod tls;
