%{
  title: "Data Sources",
  description: "Where to get EEF CNA vulnerability data: the raw CVE and OSV JSON, OSV.dev, CVE.org, the NVD and Hex"
}
---

The EEF CNA publishes every record in two formats: a CVE record (CVE JSON 5)
and an OSV record. You can read them from this site, or from the databases
that copy them. The data is licensed under CC-BY 4.0, see
[Data Licensing](/data-licensing).

OSV is the simpler format to consume. [OSV.dev](#osvdev) indexes the records by
package and version, so you can ask which advisories affect a dependency.
CVE.org has no such query: to find the CVEs of a package, you download the
records and match the affected products yourself.

## From the EEF CNA

These endpoints need no authentication.

| Endpoint | Content |
| --- | --- |
| [`/osv/all.json`](/osv/all.json) | Every published OSV record, as `id` and `modified`. |
| `/osv/<id>.json` | One OSV record, for example `/osv/EEF-CVE-2026-62272.json`. |
| [`/cves/index.json`](/cves/index.json) | Every published CVE record, as `id`, `title`, `datePublished`, `dateUpdated` and a `details` link. |
| `/cves/<CVE-ID>.json` | One CVE record in CVE JSON 5. |
| [`/feed.atom`](/feed.atom), [`/feed.rss`](/feed.rss) | New and updated records. |

```bash
curl %BASE_URL%/osv/all.json
curl %BASE_URL%/osv/EEF-CVE-2026-62272.json
```

To keep a copy current, read `/osv/all.json` and fetch each record whose
`modified` date is newer than the one you hold.

For authenticated access through GraphQL or MCP, see [API Access](/guide/api-access).

### OSV extension fields

EEF CNA OSV records carry data that the OSV schema leaves to the database.
JSON schemas describe these objects:

- The top-level `database_specific` object holds the CWE, CAPEC and CPE
  identifiers of the record. Schema:
  [`record-0.1.0.json`](/schemas/osv/record-0.1.0.json).
- Each `affected[].database_specific` object holds the affected source files,
  modules and routines of that package. Hex packages also carry the same object
  in `affected[].ecosystem_specific`. Schema:
  [`affected-0.1.0.json`](/schemas/osv/affected-0.1.0.json).

Each object names its schema in its `$schema` field.

## OSV.dev

[OSV.dev](https://osv.dev/) imports the EEF CNA OSV records. It also holds
advisories about Hex packages from other sources, such as GitHub Security
Advisories (`GHSA-…` IDs). An EEF CNA record names its CVE ID in `aliases`, or
in `upstream` for an [upstream CVE](/data-licensing#upstream-cves). It also
names the GHSA ID in `aliases` when the record links a GitHub advisory.

- Query the vulnerabilities of one package version:

  ```bash
  curl -d '{"package": {"name": "ex_aws_lambda", "ecosystem": "Hex"}, "version": "1.0.0"}' \
    https://api.osv.dev/v1/query
  ```

- Query many packages in one request with
  [`/v1/querybatch`](https://google.github.io/osv.dev/post-v1-querybatch/).
  It returns the IDs only.
- Fetch one record with `https://api.osv.dev/v1/vulns/<id>`.
- Download all Hex advisories as
  `gs://osv-vulnerabilities/Hex/all.zip`. The list of changed IDs is
  [`Hex/modified_id.csv`](https://storage.googleapis.com/osv-vulnerabilities/Hex/modified_id.csv).

See the [OSV.dev API](https://google.github.io/osv.dev/api/) and
[data dump](https://google.github.io/osv.dev/data/) documentation.

## CVE.org and the NVD

Every EEF CNA CVE is also a record of the [CVE Program](https://www.cve.org/).

- View a record at `https://www.cve.org/CVERecord?id=<CVE-ID>`.
- Fetch it as CVE JSON 5 from `https://cveawg.mitre.org/api/cve/<CVE-ID>`.
- Download all CVE records from
  [cvelistV5](https://github.com/CVEProject/cvelistV5): daily full and hourly
  delta archives are on its releases page.

A CVE record at CVE.org can hold containers from other organizations next to
the EEF CNA container. The [Data Licensing](/data-licensing) page explains which
parts the CC-BY 4.0 license covers.

The [NVD](https://nvd.nist.gov/) publishes the CVE records with its own
analysis. Fetch one record from
`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE-ID>`.

## Hex

Hex gives the advisories of a package and its releases. Each advisory links to
its OSV.dev record.

- **Hex API:** the package (`/api/packages/<name>`) and release
  (`/api/packages/<name>/releases/<version>`) responses carry a
  `security_advisories` list. Each advisory has its `id`, `summary`, `aliases`,
  CVSS score and rating, `affected` versions, and links to the OSV record
  (`api_url`, `html_url`). See the
  [Hex API specification](https://github.com/hexpm/specifications/blob/46894544197f7fd0cfa948d59497a066bf0a8e7c/apiary.apib#L1010).
- **[`hex_core`](https://hex.pm/packages/hex_core):**
  [`hex_repo:get_package/2`](https://hex-core.hexdocs.pm/hex_repo.html#get_package/2)
  reads the package from the repository, with its `advisories` and the
  `advisory_indexes` of each release. From `hex_core` 0.17, each advisory has
  its `aliases`, and
  [`hex_advisory:group_for_display/1`](https://hex-core.hexdocs.pm/hex_advisory.html#group_for_display/1)
  merges advisories that name the same vulnerability, such as an EEF CNA record
  and a GHSA.
