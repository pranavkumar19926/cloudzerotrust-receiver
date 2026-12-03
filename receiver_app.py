"""CloudZeroTrust — friend unlock page (standalone).

Deploy ONLY this file + receiver_requirements.txt (e.g. free Streamlit Cloud)
and share the link with your friend. No login, no ML models, no private data:
your friend uploads the `.czt` parcel from Telegram, pastes the private key
you sent separately, and downloads the original file.

Crypto is stdlib-only (base64 / hashlib / json + pow-based RSA), so the only
dependency is Streamlit itself.
"""
from __future__ import annotations

import base64
import hashlib
import json

import streamlit as st

st.set_page_config(page_title="Open CloudZeroTrust parcel", page_icon=":material/key:",
                   layout="centered")


# ------------------------------------------------- pure logic (testable)
def parse_package(raw: bytes) -> dict:
    try:
        pkg = json.loads(raw.decode())
    except Exception as exc:  # noqa: BLE001
        raise ValueError("That file is not a .czt parcel.") from exc
    if pkg.get("format") != "czt/1" or "cipher" not in pkg:
        raise ValueError("That file is not a CloudZeroTrust (.czt) parcel.")
    return pkg


def rsa_decrypt_b64(cipher_b64: str, priv: dict) -> bytes:
    d, n = int(priv["d"]), int(priv["n"])
    raw = base64.b64decode(cipher_b64.encode())
    k = (n.bit_length() + 7) // 8
    if len(raw) % k != 0:
        raise ValueError("Parcel is corrupted (bad block size).")
    out = b""
    for i in range(0, len(raw), k):
        c = int.from_bytes(raw[i:i + k], "big")
        m = pow(c, d, n)
        out += m.to_bytes((m.bit_length() + 7) // 8 or 1, "big")
    return base64.b64decode(out)


def unlock_package(pkg_bytes: bytes, priv: dict) -> tuple[str, bytes, dict]:
    pkg = parse_package(pkg_bytes)
    if "d" not in priv or "n" not in priv:
        raise ValueError("Key must be the JSON object with “d” and “n”.")
    raw = rsa_decrypt_b64(pkg["cipher"], priv)
    if hashlib.sha256(raw).hexdigest() != pkg.get("sha256"):
        raise ValueError("Integrity check failed — parcel was modified in transit.")
    return pkg.get("filename", "file"), raw, pkg


def key_from_text(text: str) -> dict:
    start = text.find("{")
    if start < 0:
        raise ValueError("No JSON key found — copy the full { ... } block.")
    key = json.loads(text[start:])
    if "d" not in key or "n" not in key:
        raise ValueError("Key JSON needs “d” and “n” fields.")
    return key


# ------------------------------------------------------------- UI
st.title("Open your locked parcel")
st.caption("Got a `.czt` file on Telegram? Unlock it here with the private key sent separately.")

pkg_file = st.file_uploader("Step 1 · Upload the parcel (.czt)", type=["czt"],
                            key="recv_pkg",
                            help="In Telegram, tap the .czt message → download, then upload it here.")
mode = st.radio("Step 2 · Your private key", ["Paste the key", "Upload the key file"],
                horizontal=True, key="recv_mode")
priv = None
if mode == "Paste the key":
    pasted = st.text_area("Private key JSON", key="recv_paste",
                          placeholder='Paste the full { "d": ..., "n": ... } message here')
    if pasted.strip():
        try:
            priv = key_from_text(pasted)
            st.success("Key accepted.")
        except Exception as exc:  # noqa: BLE001
            st.error(str(exc))
else:
    kf = st.file_uploader("Key file (.txt / .json)", type=["txt", "json"], key="recv_keyfile")
    if kf is not None:
        try:
            priv = key_from_text(kf.getvalue().decode())
            st.success("Key accepted.")
        except Exception as exc:  # noqa: BLE001
            st.error(str(exc))

if st.button("Unlock parcel", icon=":material/lock_open:", type="primary", width="stretch"):
    if pkg_file is None:
        st.warning("Upload the `.czt` parcel first (step 1).")
        st.stop()
    if priv is None:
        st.warning("Provide the private key first (step 2).")
        st.stop()
    try:
        fname, raw, pkg = unlock_package(pkg_file.getvalue(), priv)
        st.success(f"Unlocked **{fname}** ({len(raw):,} bytes) — sent by "
                   f"{pkg.get('sender', 'your friend')} · integrity check passed.")
        st.download_button(f"Download {fname}", raw, file_name=fname,
                           icon=":material/download:", width="stretch")
        st.caption("Tip: delete the key message on Telegram now that you've unlocked the file.")
        with st.expander("Parcel details"):
            st.json({k: (str(v)[:120] + "…" if k == "cipher" else v)
                     for k, v in pkg.items() if k != "cipher"})
    except Exception as exc:  # noqa: BLE001
        st.error(f"Cannot unlock: {exc}")
