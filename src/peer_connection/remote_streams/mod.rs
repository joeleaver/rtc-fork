//! Whose is this SSRC: the one table of the RTP streams the far side sends.
//!
//! Everything that depends on who owns an SSRC reads it here or is derived from here: the section
//! a packet is delivered to, the media a retransmission repairs, what the interceptors are bound
//! to, the inbound statistics, and the codings a received track shows ([`RemoteStreams::codings`]).
//! A *section* is a transceiver, by its index.
//!
//! # Ways in
//!
//! - **Declared**: the applied description names the SSRC on a section ([`RemoteStreams::describe`]).
//!   The description stands: what a packet says of itself changes nothing.
//! - **Learned by MID** (RFC 8843 9.2): the packet names a section whose description names no
//!   SSRC, and, when it names layers, one of those. A packet that names another section later
//!   moves the stream, unless it is older than one already heard.
//! - **Learned by payload type** (RFC 8843 9.2): only when a single section may be sent that
//!   payload type. Those are the sections the applied descriptions set up to receive it and,
//!   while an offer is open, those it would set up, as their media may be ahead of the answer. A
//!   section stopped here counts until a description is applied that has it no more, as the far
//!   side sends until then. With several, the packet is nobody's.
//!
//!   The streams of a section that has stopped are remembered ([`MAX_ENDED`]), and a late packet
//!   of one is not learned this way.
//!
//! # Ways out
//!
//! - its section **stops** (`stop()`, a rejected section, a rollback), or the connection closes;
//! - a **description** gives the SSRC to another section, or names the section's streams another way;
//! - a packet's MID names another section, or none (above);
//! - it makes **room**: of a full layer or section, the stream not heard for the longest time goes.
//!
//! A pause is no way out: a sender names its section only until the first receiver report, so a
//! forgotten stream could not be told apart when it resumes.
//!
//! # Invariants
//!
//! [`RemoteStreams::check`] verifies these in debug builds after every change:
//!
//! 1. An SSRC has one entry, so one section and one role: media, or the repair flow of one media
//!    stream of the same section, each naming the other.
//! 2. A stopped section has no stream and never receives again.
//! 3. A section that declares a stream has no other; one that declares layers has only streams of
//!    those, each layer once.
//! 4. A layer has at most [`MAX_LAYER_STREAMS`] streams and a section [`MAX_SECTION_STREAMS`].
//! 5. The interceptors are bound to an entry of the table or to none: each binding is held by the
//!    media stream it belongs to and is undone with it.
//! 6. Each section lists the SSRCs of its entries, and no others.
//! 7. The tracks' codings and the inbound statistics hold no SSRC that is not a media entry here.

#[cfg(test)]
mod call_tests;
mod description;
mod invariants;
mod naming;
mod packets;
#[cfg(test)]
mod repair_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

use crate::media_stream::track::MediaStreamTrackId;
use crate::peer_connection::configuration::interceptor_registry::create_stream_info;
use crate::peer_connection::configuration::media_engine::{MIME_TYPE_RTX, MediaEngine};
use crate::rtp_transceiver::internal::RTCRtpTransceiverInternal;
use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    find_fec_payload_type, find_rtx_payload_type, is_repair_codec, parse_rtx_apt,
};
use crate::rtp_transceiver::rtp_sender::rtp_header_extension_capability::RTCRtpHeaderExtensionCapability;
use crate::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RTCRtpFecParameters, RTCRtpParameters, RTCRtpRtxParameters,
};
use crate::rtp_transceiver::{PayloadType, SSRC};
use crate::statistics::accumulator::RTCStatsAccumulator;
use bytes::Bytes;
use interceptor::{Interceptor, StreamInfo};
use naming::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// How many learned streams a layer keeps (a section without layers is one). A sender uses one at
/// a time, and two for a moment when it changes its SSRC; the rest is room for one that goes back
/// and forth between a few sources.
pub(crate) const MAX_LAYER_STREAMS: usize = 16;

/// How many learned streams a section keeps over all its layers, and how many layers.
pub(crate) const MAX_SECTION_STREAMS: usize = 64;

/// How many streams of stopped sections are remembered, the newest: a few full sections.
const MAX_ENDED: usize = 4 * MAX_SECTION_STREAMS;

/// How far behind the newest packet of a stream one may be and still be a late packet, rather
/// than one of a sender that began its sequence numbers anew.
const REORDERED: u16 = 1000;

/// What the table acts on when it changes.
pub(crate) struct Connection<'a> {
    pub(crate) transceivers: &'a mut [RTCRtpTransceiverInternal],
    pub(crate) media_engine: &'a MediaEngine,
    pub(crate) interceptor: &'a mut dyn Interceptor,
    pub(crate) stats: &'a mut RTCStatsAccumulator,
}

/// How the description of a section names its streams.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) enum Declares {
    /// Not at all: the section takes those its packets bring.
    #[default]
    Nothing,
    Stream {
        ssrc: SSRC,
        rtx: Option<SSRC>,
        fec: Option<SSRC>,
    },
    /// Simulcast layers, by rid; packets bring their SSRCs.
    Layers(Vec<String>),
}

/// What an applied description says of one section.
#[derive(Clone, Debug, Default)]
pub(crate) struct Described {
    /// The far side sends here, and we receive.
    pub(crate) receiving: bool,
    pub(crate) declares: Declares,
    /// What the far side may send here. A section that was stopped here has them too, for as long
    /// as the descriptions let the far side send.
    pub(crate) payload_types: Vec<PayloadType>,
}

/// A stream whose track is to be announced.
#[derive(Debug, PartialEq)]
pub(crate) struct Opened {
    pub(crate) section: usize,
    pub(crate) track_id: MediaStreamTrackId,
    pub(crate) stream_id: String,
    pub(crate) ssrc: SSRC,
    pub(crate) rid: Option<String>,
}

/// What a packet did to the table.
#[derive(Debug, PartialEq)]
pub(crate) enum Arrival {
    /// Nothing: its stream is open already, or it is nobody's.
    Unchanged,
    Opened(Opened),
    /// It is a late one of the section its stream has left, to be dropped.
    Late,
}

#[derive(Debug)]
struct Stream {
    section: usize,
    /// When it was last heard, in packets of the connection.
    heard: u64,
    /// Its newest sequence number, once one is heard.
    sequence: Option<u16>,
    role: Role,
}

#[derive(Debug)]
enum Role {
    Media(Media),
    Repair { of: SSRC, flow: Flow },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Flow {
    Rtx,
    Fec,
}

#[derive(Debug, Default)]
struct Media {
    /// Empty for a stream of no layer.
    rid: String,
    rtx: Option<SSRC>,
    fec: Option<SSRC>,
    /// `None` until a packet that arrives after the last description names it.
    codec: Option<RTCRtpCodec>,
    /// What the interceptors were told, to be taken back.
    bound: Vec<StreamInfo>,
}

impl Media {
    fn repair_mut(&mut self, flow: Flow) -> &mut Option<SSRC> {
        match flow {
            Flow::Rtx => &mut self.rtx,
            Flow::Fec => &mut self.fec,
        }
    }
}

#[derive(Debug, Default)]
struct Section {
    receiving: bool,
    stopped: bool,
    declares: Declares,
    /// What the applied descriptions let the far side send here.
    payload_types: Vec<PayloadType>,
    /// The entries of the table that are this section's: media and repair flows.
    streams: BTreeSet<SSRC>,
}

impl Section {
    /// The applied description names the section's SSRCs, and stands whatever a packet says. That
    /// of a paused section names none any more.
    fn names_streams(&self) -> bool {
        self.receiving && matches!(self.declares, Declares::Stream { .. })
    }
}

/// The sections that may be sent a payload type.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Senders {
    #[default]
    None,
    One(usize),
    Several,
}

/// For each payload type, the sections that may be sent it.
#[derive(Clone, Debug)]
struct PayloadTypes([Senders; 128]);

impl PayloadTypes {
    fn of(sections: &[Section]) -> Self {
        let mut all = Self([Senders::None; 128]);
        for (section, of) in sections.iter().enumerate() {
            all.add(section, &of.payload_types);
        }
        all
    }

    fn add(&mut self, section: usize, payload_types: &[PayloadType]) {
        for payload_type in payload_types {
            if let Some(senders) = self.0.get_mut(usize::from(*payload_type)) {
                *senders = match *senders {
                    Senders::None => Senders::One(section),
                    Senders::One(known) if known == section => Senders::One(known),
                    _ => Senders::Several,
                };
            }
        }
    }

    fn only_section(&self, payload_type: PayloadType) -> Option<usize> {
        match self.0.get(usize::from(payload_type))? {
            Senders::One(section) => Some(*section),
            _ => None,
        }
    }
}

pub(crate) struct RemoteStreams {
    streams: BTreeMap<SSRC, Stream>,
    sections: Vec<Section>,
    /// By the applied descriptions.
    agreed: PayloadTypes,
    /// By those and the latest offer. Read only while that is open.
    offered: PayloadTypes,
    /// The media streams of stopped sections, the latest last.
    ended: VecDeque<SSRC>,
    names: Names,
    /// Packets that have arrived.
    clock: u64,
    /// The statistics outlive the streams of a closed connection.
    closed: bool,
}

impl Default for RemoteStreams {
    fn default() -> Self {
        Self {
            streams: BTreeMap::new(),
            sections: Vec::new(),
            agreed: PayloadTypes::of(&[]),
            offered: PayloadTypes::of(&[]),
            ended: VecDeque::new(),
            names: Names::default(),
            clock: 0,
            closed: false,
        }
    }
}

/// Reading the table.
impl RemoteStreams {
    /// The section whose media `ssrc` is.
    pub(crate) fn section_of(&self, ssrc: SSRC) -> Option<usize> {
        let stream = self.streams.get(&ssrc)?;
        matches!(stream.role, Role::Media(_)).then_some(stream.section)
    }

    /// The media a retransmission (RFC 4588) repairs: its SSRC and payload type. `None` if `ssrc`
    /// is no retransmission flow, or the payload type names no codec it retransmits.
    pub(crate) fn retransmitted(
        &self,
        transceivers: &[RTCRtpTransceiverInternal],
        ssrc: SSRC,
        payload_type: PayloadType,
    ) -> Option<(SSRC, PayloadType)> {
        let stream = self.streams.get(&ssrc)?;
        let Role::Repair {
            of,
            flow: Flow::Rtx,
        } = stream.role
        else {
            return None;
        };
        let codecs = codecs_of(transceivers, stream.section);
        Some((of, retransmitted_payload_type(codecs, payload_type)?))
    }

    /// The codings of a section's track: one for each stream, and one without an SSRC for each
    /// layer that has none yet.
    fn codings(&self, section: usize) -> Vec<RTCRtpEncodingParameters> {
        let mut streams: Vec<_> = self.media_of(section).collect();
        streams.sort_by_key(|(_, stream, _)| stream.heard);
        let codings = |rid: &str| -> Vec<_> {
            streams
                .iter()
                .filter(|(_, _, media)| media.rid == rid)
                .map(|(ssrc, _, media)| RTCRtpEncodingParameters {
                    rtp_coding_parameters: RTCRtpCodingParameters {
                        rid: rid.to_owned(),
                        ssrc: Some(*ssrc),
                        rtx: media.rtx.map(|ssrc| RTCRtpRtxParameters { ssrc }),
                        fec: media.fec.map(|ssrc| RTCRtpFecParameters { ssrc }),
                    },
                    codec: media.codec.clone().unwrap_or_default(),
                    ..Default::default()
                })
                .collect()
        };
        let Some(Declares::Layers(rids)) = self.sections.get(section).map(|s| &s.declares) else {
            return codings("");
        };
        rids.iter()
            .flat_map(|rid| {
                let mut layer = codings(rid);
                if layer.is_empty() {
                    layer.push(RTCRtpEncodingParameters {
                        rtp_coding_parameters: RTCRtpCodingParameters {
                            rid: rid.clone(),
                            ..Default::default()
                        },
                        ..Default::default()
                    });
                }
                layer
            })
            .collect()
    }

    fn media_of(&self, section: usize) -> impl Iterator<Item = (SSRC, &Stream, &Media)> {
        let known = self.sections.get(section).map(|of| &of.streams);
        known.into_iter().flatten().filter_map(|ssrc| {
            let stream = self.streams.get(ssrc)?;
            match &stream.role {
                Role::Media(media) => Some((*ssrc, stream, media)),
                Role::Repair { .. } => None,
            }
        })
    }

    fn media_mut(&mut self, ssrc: SSRC) -> Option<&mut Media> {
        match &mut self.streams.get_mut(&ssrc)?.role {
            Role::Media(media) => Some(media),
            Role::Repair { .. } => None,
        }
    }

    /// The section a packet of an unknown SSRC belongs to, if that is certain and it receives.
    fn section_for(
        &self,
        transceivers: &[RTCRtpTransceiverInternal],
        header: &rtp::Header,
        negotiated: bool,
    ) -> Option<usize> {
        let section = if let Some(mid) = name(header, self.names.mid) {
            // A stopped section may have the name of one that took its place.
            (0..self.sections.len())
                .find(|i| !self.sections[*i].stopped && is_named(transceivers, *i, &mid))?
        } else {
            let payload_types = if negotiated {
                &self.agreed
            } else {
                &self.offered
            };
            let section = payload_types.only_section(header.payload_type)?;
            if self.ended.contains(&header.ssrc) {
                return None;
            }
            section
        };
        let receives = self.sections.get(section)?.receiving
            && transceivers.get(section)?.direction().has_recv();
        receives.then_some(section)
    }
}

/// Changing the table.
impl RemoteStreams {
    /// Lets go of the stream of a section, or of one of its layers, that was not heard for the
    /// longest time, so never of one that is being sent.
    fn release_unheard(&mut self, c: &mut Connection<'_>, section: usize, rid: Option<&str>) {
        let unheard = self
            .media_of(section)
            .filter(|(_, _, media)| rid.is_none_or(|rid| media.rid == rid))
            .min_by_key(|(_, stream, _)| stream.heard)
            .map(|(ssrc, _, _)| ssrc);
        if let Some(ssrc) = unheard {
            self.release(c, ssrc);
        }
    }

    /// A section is over: its streams are nobody's, and no late packet brings one back.
    pub(crate) fn stop(&mut self, c: &mut Connection<'_>, section: usize) {
        let ended: Vec<SSRC> = self.media_of(section).map(|(ssrc, ..)| ssrc).collect();
        self.ended.extend(ended);
        let forgotten = self.ended.len().saturating_sub(MAX_ENDED);
        self.ended.drain(..forgotten);
        self.release_of(c, section, |_, _| true);
        let section_state = self.section_mut(section);
        *section_state = Section {
            stopped: true,
            payload_types: std::mem::take(&mut section_state.payload_types),
            ..Default::default()
        };
        self.project(c, section);
        self.check(c);
    }

    /// A stopped section's transceiver is taken out of the list, and those after it move up.
    pub(crate) fn section_removed(&mut self, removed: usize) {
        if removed < self.sections.len() {
            self.sections.remove(removed);
        }
        for stream in self.streams.values_mut() {
            stream.section -= usize::from(stream.section > removed);
        }
        self.agreed = PayloadTypes::of(&self.sections);
        self.offered = self.agreed.clone(); // the offer is rolled back
    }

    /// The connection closes. Its statistics can still be read.
    pub(crate) fn close(&mut self, c: &mut Connection<'_>) {
        self.closed = true;
        for stream in std::mem::take(&mut self.streams).into_values() {
            if let Role::Media(media) = stream.role {
                for info in &media.bound {
                    c.interceptor.unbind_remote_stream(info);
                }
            }
        }
        for section in 0..self.sections.len() {
            self.sections[section] = Section {
                stopped: true,
                ..Default::default()
            };
            self.project(c, section);
        }
        self.check(c);
    }

    /// The one way out of the table: a media stream goes with its repair flows, and a repair flow
    /// leaves its media stream to open again without it.
    fn release(&mut self, c: &mut Connection<'_>, ssrc: SSRC) {
        let Some(stream) = self.remove(ssrc) else {
            return;
        };
        match stream.role {
            Role::Media(media) => {
                for info in &media.bound {
                    c.interceptor.unbind_remote_stream(info);
                }
                for repair in [media.rtx, media.fec].into_iter().flatten() {
                    self.remove(repair);
                }
                c.stats.remove_inbound_rtp_stream(ssrc);
            }
            Role::Repair { of, flow } => {
                c.stats.remove_inbound_repair_flow(ssrc, of);
                let Some(media) = self.media_mut(of) else {
                    return;
                };
                *media.repair_mut(flow) = None;
                media.codec = None;
                media.bound.retain(|info| {
                    if info.ssrc == ssrc {
                        c.interceptor.unbind_remote_stream(info);
                    }
                    info.ssrc != ssrc
                });
            }
        }
    }

    fn insert(&mut self, ssrc: SSRC, stream: Stream) {
        self.sections[stream.section].streams.insert(ssrc);
        self.streams.insert(ssrc, stream);
    }

    fn remove(&mut self, ssrc: SSRC) -> Option<Stream> {
        let stream = self.streams.remove(&ssrc)?;
        self.sections[stream.section].streams.remove(&ssrc);
        Some(stream)
    }

    /// Lets go of those streams of a section that `goes` says.
    fn release_of(
        &mut self,
        c: &mut Connection<'_>,
        section: usize,
        goes: impl Fn(SSRC, &Role) -> bool,
    ) {
        let Some(of) = self.sections.get(section) else {
            return;
        };
        let known = of.streams.iter().copied();
        let gone: Vec<SSRC> = known
            .filter(|ssrc| goes(*ssrc, &self.streams[ssrc].role))
            .collect();
        for ssrc in gone {
            self.release(c, ssrc);
        }
    }

    fn release_where(&mut self, c: &mut Connection<'_>, goes: impl Fn(SSRC, &Stream) -> bool) {
        let gone: Vec<SSRC> = self
            .streams
            .iter()
            .filter(|(ssrc, stream)| goes(**ssrc, stream))
            .map(|(ssrc, _)| *ssrc)
            .collect();
        for ssrc in gone {
            self.release(c, ssrc);
        }
    }

    /// Shows a section's streams on its track.
    fn project(&self, c: &mut Connection<'_>, section: usize) {
        if let Some(transceiver) = c.transceivers.get_mut(section)
            && let Some(receiver) = transceiver.receiver_mut()
        {
            receiver.track_mut().set_codings(self.codings(section));
        }
    }

    fn section_mut(&mut self, section: usize) -> &mut Section {
        if self.sections.len() <= section {
            self.sections.resize_with(section + 1, Section::default);
        }
        &mut self.sections[section]
    }
}
