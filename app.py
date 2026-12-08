"""Sample landing page for a Trusted Research System (TRS).

It shows the TRS description and its signing key, and lists the TROs in the
data directory with their signing files. See README.md for the settings.
"""

import json
import os
import pathlib

import gnupg
from flask import Flask, Response, render_template, send_from_directory

# Signing files of a TRO package, by signing mechanism: see "Package Contents"
# in the TRACE specification (TRO Packages).
SIGNING_FILES = {
    ".sig": "GPG signature",
    ".tsr": "Trusted timestamp",
    ".p7s": "X.509/CMS signature",
}


def required_env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Set {name}: see README.md.")
    return value


TRS_LOCATION = required_env("TRS_LOCATION")
GPG_FINGERPRINT = required_env("GPG_FINGERPRINT").replace(" ", "").upper()
DATA_DIR = pathlib.Path(__file__).resolve().parent / "data"

with open(TRS_LOCATION, "r", encoding="utf-8") as f:
    TRS = json.load(f)

# GNUPGHOME is GnuPG's own setting; when it is unset, gnupg uses its default.
gpg = gnupg.GPG(gnupghome=os.environ.get("GNUPGHOME"))
key_map = gpg.list_keys().key_map
if GPG_FINGERPRINT not in key_map:
    raise RuntimeError(f"No public key with fingerprint {GPG_FINGERPRINT}.")
# key_map also holds subkey fingerprints; TROs embed the primary key, so compare
# against its fingerprint.
GPG_FINGERPRINT = key_map[GPG_FINGERPRINT]["fingerprint"]
PUBLIC_KEY = gpg.export_keys(GPG_FINGERPRINT)

app = Flask(__name__)


def trs_id(trs):
    """The TRS identifier, chosen as tro-utils chooses it."""
    return trs.get("@id") or trs.get("schema:url")


def capabilities(trs):
    """Capability types; JSON-LD allows a node, a bare IRI, or a list of either."""
    caps = trs.get("trov:hasCapability", [])
    if not isinstance(caps, list):
        caps = [caps]
    names = [c.get("@type") or c.get("@id") if isinstance(c, dict) else c for c in caps]
    return [name for name in names if name]


def key_fingerprint(armored_key):
    """Fingerprint of the first key in an ASCII-armored public key."""
    if not armored_key:
        return None
    keys = gpg.scan_keys_mem(armored_key)
    return keys[0]["fingerprint"] if keys else None


def as_node(value):
    """value if it is a JSON-LD node object, else an empty node."""
    return value if isinstance(value, dict) else {}


def tro_node(declaration):
    """The TRO node of a declaration: the first node of @graph, if there is one."""
    with open(declaration, "r", encoding="utf-8") as f:
        document = as_node(json.load(f))
    graph = document.get("@graph", document)
    if isinstance(graph, list):
        graph = graph[0] if graph else {}
    return as_node(graph)


def describe_tro(declaration):
    """Name, date and signing key of a TRO, read from its declaration."""
    stem = declaration.stem
    try:
        graph = tro_node(declaration)
    except (OSError, ValueError):
        graph, readable = {}, False
    else:
        readable = True
    assembled_by = as_node(graph.get("trov:wasAssembledBy"))
    public_key = assembled_by.get("trov:publicKey")
    fingerprint = key_fingerprint(public_key if isinstance(public_key, str) else None)
    return {
        "declaration": declaration.name,
        "readable": readable,
        "name": graph.get("schema:name"),
        "created": graph.get("schema:dateCreated"),
        "trs_name": assembled_by.get("schema:name"),
        "fingerprint": fingerprint,
        "signed_by_this_trs": fingerprint == GPG_FINGERPRINT,
        "signing_files": [
            (label, stem + suffix)
            for suffix, label in SIGNING_FILES.items()
            if (DATA_DIR / (stem + suffix)).is_file()
        ],
    }


@app.route("/pubkey", methods=["GET"])
def send_pubkey():
    """The TRS's GPG public key, ASCII-armored."""
    return Response(PUBLIC_KEY, mimetype="text/plain")


@app.route("/trs.jsonld", methods=["GET"])
def send_trs():
    """The TRS description, as given in TRS_LOCATION."""
    return send_from_directory(*os.path.split(os.path.abspath(TRS_LOCATION)))


@app.route("/", methods=["GET"])
def default_html_index():
    """Landing page: the TRS, its key, and the TROs it has published."""
    tros = [
        describe_tro(p)
        for p in sorted(DATA_DIR.glob("*.jsonld"), reverse=True)
        if p.is_file()
    ]
    return render_template(
        "index.html",
        trs_id=trs_id(TRS),
        trs_name=TRS.get("schema:name"),
        trs_description=TRS.get("schema:description"),
        trs_capabilities=capabilities(TRS),
        fingerprint=GPG_FINGERPRINT,
        tros=tros,
    )


@app.route("/run/<path:path>", methods=["GET"])
def send_run(path):
    """Files of the published TROs."""
    return send_from_directory(DATA_DIR, path)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
