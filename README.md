# Example TRS landing page

A sample landing page for a Trusted Research System (TRS) under [TRACE](https://transparency-certified.github.io/). It shows:

- the TRS description: name, identifier and capabilities, and the description file itself;
- the fingerprint and public key of the GPG key the TRS signs with;
- the TROs in `data/`, with their signing files, and whether each was signed with this server's key.

A TRO carries the public key it was signed with (`trov:publicKey`), so a verifier needs an independent source to confirm that the key belongs to the TRS. This page is such a source. See [Signing identity and trust](https://transparency-certified.github.io/trace-specification/docs/tro-packages/#signing-identity-and-trust) in the specification.

It is a starting point, not a production server. For a step-by-step setup, see the [provider tutorial](https://transparency-certified.github.io/example/provider-tutorial/).

![The landing page, listing one TRO with its declaration, signature and timestamp, followed by the server's identifier, capabilities, description and key](screenshot.png)

## Settings

| Variable | Required | Meaning |
|---|---|---|
| `TRS_LOCATION` | yes | Path to the TRS description (`trs.jsonld`), the profile you pass to `tro-utils --profile`. |
| `GPG_FINGERPRINT` | yes | Fingerprint of the TRS signing key, as for `tro-utils sign`. |
| `GNUPGHOME` | no | GnuPG directory holding that key. GnuPG's default when unset. |

The server reads these terms from the TRS description; all are optional:

| Term | Shown as |
|---|---|
| `schema:name` | Page title |
| `schema:description` | Introduction |
| `@id`, otherwise `schema:url` | Identifier (the same choice `tro-utils` makes) |
| `trov:hasCapability` | Capabilities |

## Publishing TROs

Copy each TRO's files into `data/`, named as `tro-utils` names them: the declaration `NAME.jsonld` and its signing files, `NAME.sig` and `NAME.tsr` (GPG) or `NAME.p7s` (X.509/CMS).

## Running

```bash
python3 -m pip install -r requirements.txt
export TRS_LOCATION=~/trs.jsonld GPG_FINGERPRINT=...
python3 app.py
```

The page is at `http://localhost:5000/`.
