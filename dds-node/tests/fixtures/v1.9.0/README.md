# Provisioning bundle from DDS 1.9.0

Made on 2027-01-01 with the unchanged source of release 1.9.0 (commit
`0d7c293`). It belongs to one throwaway domain, `fixture19.dds`. **The domain
key inside is public (passphrase `fixture-passphrase`): never use it for
anything else. Do not regenerate the file with newer code.**

| File | Content |
|---|---|
| `provision-v6.dds` | bundle version 6: hybrid domain, first administrator `urn:vouchsafe:admin.fixture19`, one peer address with an IP address |

Used by `a_bundle_from_dds_1_9_0_still_loads` in `dds-node/src/provision.rs`.
