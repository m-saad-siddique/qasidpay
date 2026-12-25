# W8 layers - 9. SBOM (CycloneDX) + SBOM scan

## What was built
`bin/security-scan` (W1) got a 4th step, additive. Run it with `bin/dlock bin/security-scan`:
1. `trivy image --format cyclonedx` writes the SBOM of each image we ship:
   - `docs/evidence/W8-sbom.cdx.json` for `qasidpay-app:latest`, which is used by web, jobs, chain-relayer, migrate and egress. It lists the Debian OS packages and every gem in `Gemfile.lock`. Turbo and Stimulus JS come from gems, so they are covered too.
   - `docs/evidence/W8-sbom-pgbouncer.cdx.json` for `qasidpay-pgbouncer:latest`.
2. A python3 check runs on the host (no Ruby). It parses each SBOM and fails the scan unless:
   - `bomFormat` is CycloneDX
   - there are components
   - every library has a version
   
   It also prints the spec version, the serial number, component counts per package type, the number of dependency records and the number of components missing a purl.
3. `trivy sbom` scans the SBOM file itself (HIGH/CRITICAL with a fix available, exit 1 on a finding). The scan runs only on the inventory, so it proves the SBOM alone is enough to re-assess the release later when a new CVE is published. Nobody needs to pull the image again.

The report is `docs/evidence/W1-security-scan.txt` (one file, as before). The result line covers all four steps.

## Decisions
* **Trivy as the generator, not syft or a bundler plugin.** Trivy 0.77 is already pinned in the script (`aquasec/trivy:0.77.0`, 259 MB, already on disk) and shares the same cache volume. Syft would add another image on a tight disk. `cyclonedx-ruby` would only see gems, not the Debian packages in the runtime image, and a vulnerable libssl or glibc matters as much as a gem. Trivy emits CycloneDX 1.6 with purls (`pkg:gem/...`, `pkg:deb/debian/...`), licences where the package declares one, and the dependency graph.
* **Image SBOM, not a source SBOM.** The image is what actually runs. A Gemfile-only SBOM misses OS libraries and anything the Dockerfile installs.
* **A second scan of the SBOM, not just the image scan.** This follows CISA's SBOM guidance: the SBOM is the artefact you keep with each release and re-scan, and it has to be enough on its own.
* **JSON is committed under `docs/evidence/`.** It is regenerated on every scan, and its serial number and timestamp change each run.

## How the SBOM meets the minimum elements
| NTIA minimum element (2021) | CycloneDX field |
|---|---|
| Supplier | `metadata.tools`, and the purl namespace of each component |
| Component name, version | `components[].name`, `.version` |
| Unique identifier | `purl`, `bom-ref` |
| Dependency relationship | `dependencies[]` |
| Author of SBOM data | `metadata.tools` (Trivy) |
| Timestamp | `metadata.timestamp` |

## References
* OWASP CycloneDX 1.6 (ECMA-424)
* NTIA "The Minimum Elements for an SBOM" (2021)
* US EO 14028 §4(e) and OMB M-22-18 (SBOMs for software supplied to government)
* CISA "Framing SBOM" and "Types of SBOM" (a build SBOM against an analyzed one)
* PCI DSS v4.0.1 6.3.2: keep an inventory of bespoke and custom software and of the third-party components in it, so vulnerabilities and patches can be managed
* SLSA v1.0 provenance (next step: sign the SBOM as an attestation)
* EU Cyber Resilience Act Annex I §2(1) (an SBOM of at least the top-level dependencies)

## Result
See "Run" below. It records the counts and the scan outcome of the last `bin/dlock bin/security-scan`.

## How to run
```sh
bin/dlock bin/security-scan                        # all four steps; KEEP_TRIVY_CACHE=1 keeps the 1 GB DB
python3 -c "import json; d=json.load(open('docs/evidence/W8-sbom.cdx.json')); print(d['specVersion'], len(d['components']))"
docker run --rm -v "$PWD/docs/evidence:/out:ro" aquasec/trivy:0.77.0 sbom /out/W8-sbom.cdx.json   # re-scan a stored SBOM
```
