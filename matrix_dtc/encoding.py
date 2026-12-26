"""Encoding helpers matching continuwuity's database serializer.

Continuwuity uses a custom serde serializer (src/database/ser.rs):

* tuple fields are separated by 0xFF
* strings are raw UTF-8 bytes
* integers are big-endian
* bool is one byte (0 or 1)
* Option::None serializes to zero bytes
* database::Json(T) serializes T as JSON

This module deliberately keeps every helper explicit so the byte layout of
each map entry can be audited against the Rust source.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

SEP = b"\xff"


def b(value: str | bytes) -> bytes:
    if isinstance(value, bytes):
        return value
    return value.encode("utf-8")


def u32(value: int) -> bytes:
    return int(value).to_bytes(4, "big")


def u64(value: int) -> bytes:
    return int(value).to_bytes(8, "big", signed=False)


def i64_as_u64(value: int) -> bytes:
    return (int(value) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")


def boolean(value: bool) -> bytes:
    return b"\x01" if value else b"\x00"


def opt(value: str | bytes | None) -> bytes:
    """Encode Option<T> where None is the empty byte string."""
    return b"" if value is None else b(value)


def tuple_key(*fields: bytes) -> bytes:
    """Encode a Rust tuple: fields joined by 0xFF."""
    return SEP.join(fields)


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def raw_json(value: str | bytes | dict[str, Any] | list[Any]) -> bytes:
    """Return compact JSON bytes, accepting parsed objects or raw JSON text."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return json_bytes(value)


def parse_json(value: str | bytes | None, default: Any = None) -> Any:
    if value is None:
        return default
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    if value == "":
        return default
    return json.loads(value)


def parse_json_or(value: str | bytes | None, default: Any) -> Any:
    try:
        parsed = parse_json(value, default)
        return default if parsed is None else parsed
    except (ValueError, TypeError):
        return default


def state_hash(compressed_state: Iterable[bytes]) -> bytes:
    """SHA-256 over sorted compressed state entries separated by 0xFF.

    Matches conduwuit::utils::hash::sha256::delimited.
    """
    digest = hashlib.sha256()
    first = True
    for entry in compressed_state:
        if not first:
            digest.update(SEP)
        digest.update(entry)
        first = False
    return digest.digest()


def compressed_state_event(shortstatekey: int, shorteventid: int) -> bytes:
    return u64(shortstatekey) + u64(shorteventid)


# Every non-default column family defined in src/database/maps.rs. Creating all
# of them makes the resulting database indistinguishable from one created by
# continuwuity itself (the server would also create any missing families).
ALL_MAP_NAMES = [
    "alias_roomid",
    "alias_userid",
    "aliasid_alias",
    "backupid_algorithm",
    "backupid_etag",
    "backupkeyid_backup",
    "bannedroomids",
    "clientid_clientmetadata",
    "disabledroomids",
    "email_localpart",
    "eventid_outlierpdu",
    "eventid_pduid",
    "eventid_shorteventid",
    "global",
    "id_appserviceregistrations",
    "keychangeid_userid",
    "keyid_key",
    "lazyloadedids",
    "localpart_email",
    "mediaid_file",
    "mediaid_user",
    "onetimekeyid_onetimekeys",
    "openidsubject_localpart",
    "openidsubject_currentpictureurl",
    "openidsubjectprofilefield_url",
    "fallbackkeyid_fallbackkey",
    "passwordresettoken_info",
    "pduid_pdu",
    "pduid_unredactedcontent",
    "publicroomids",
    "pushkey_deviceid",
    "presenceid_presence",
    "userid_presencerecipients",
    "readreceiptid_readreceipt",
    "referencedevents",
    "refreshtoken_refreshtokeninfo",
    "registrationtoken_info",
    "remoteuserid_remoteuser",
    "roomid_invitedcount",
    "roomid_inviteviaservers",
    "roomid_joinedcount",
    "roomid_lasttimelinecount",
    "roomid_pduleaves",
    "roomid_shortroomid",
    "roomid_shortstatehash",
    "roomid_mindepth",
    "roomserverids",
    "roomsynctoken_shortstatehash",
    "roomts_pduid",
    "roomuserdataid_accountdata",
    "roomuserid_invitecount",
    "roomuserid_joined",
    "roomuserid_lastprivatereadupdate",
    "roomuserid_leftcount",
    "roomuserid_knockedcount",
    "roomuserid_privateread",
    "roomuseroncejoinedids",
    "roomusertype_roomuserdataid",
    "senderkey_pusher",
    "senderkey_webpushbackoff",
    "senderkey_webpushstate",
    "servernamekeyid_response",
    "servercurrentevent_data",
    "servername_destination",
    "servername_educount",
    "servername_override",
    "servernameevent_data",
    "serverroomids",
    "shorteventid_authchain",
    "shorteventid_eventid",
    "shorteventid_shortstatehash",
    "shortstatehash_statediff",
    "shortstatekey_statekey",
    "softfailedeventids",
    "rejectedeventids",
    "statehash_shortstatehash",
    "statekey_shortstatekey",
    "threadid_userids",
    "todeviceid_events",
    "tofrom_relation",
    "token_userdeviceid",
    "tokenids",
    "url_previews",
    "userdeviceid_metadata",
    "userdeviceid_token",
    "userdeviceid_previoustoken",
    "userdevicesessionid_uiaainfo",
    "userdevicetxnid_response",
    "userdeviceid_oauthsessioninfo",
    "userdeviceid_tokenexpires",
    "userfilterid_filter",
    "userid_avatarurl",
    "userid_blurhash",
    "userid_deactivated",
    "userid_dehydrateddevice",
    "userid_devicelistversion",
    "userid_displayname",
    "userid_lastonetimekeyupdate",
    "userid_masterkeyid",
    "userid_origin",
    "userid_password",
    "userid_suspension",
    "userid_lock",
    "userid_logindisabled",
    "userid_presenceid",
    "userid_selfsigningkeyid",
    "userid_usersigningkeyid",
    "useridprofilekey_value",
    "openidtoken_expiresatuserid",
    "logintoken_expiresatuserid",
    "roomuserid_lastnotificationread",
    "userroomid_highlightcount",
    "userroomid_invitestate",
    "userroomid_joined",
    "userroomid_leftstate",
    "userroomid_knockedstate",
    "userroomid_notificationcount",
    "userroomid_invitesender",
    "websessionid_session",
    "delayid_scheduleddelayedevent",
    "delayid_finalizeddelayedevent",
    "useriddelayid",
    "useridfinalizedtsdelayid",
]
