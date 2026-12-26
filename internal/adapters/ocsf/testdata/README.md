# Pinned copies of the schema

The two files with a name that ends in `.schema.json` are the JSON Schema of two classes of the [Open Cybersecurity Schema Framework](https://schema.ocsf.io), version 1.10.0, with the profiles that the writer uses. They are as the schema server gave them on 2026-12-26, not edited:

| File | From |
| --- | --- |
| `detection_finding-1.10.0.schema.json` | `https://schema.ocsf.io/schema/1.10.0/classes/detection_finding?profiles=host,datetime,security_control` |
| `application_error-1.10.0.schema.json` | `https://schema.ocsf.io/schema/1.10.0/classes/application_error?profiles=host,datetime` |

The schema is licensed under Apache-2.0, as the user space code of this repository is.

The tests check every document that the writer makes against them. To move to another version, get both files again with the new number, change `SchemaVersion` and run the tests.

Only a finding can say that an execution was refused, so only its copy has the profile `security_control`.

`golden/` has one alert of each rule, one about an execution that was refused and one loss, as the writer writes them, indented so that they can be read. They are made again with:

```console
$ go test ./internal/adapters/ocsf/ -run TestTheDocumentsAreTheReviewedOnes -update
```

Look at what changed before committing them.
