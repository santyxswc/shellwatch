# Detections

One sheet for each rule, in the form of the Palantir Alerting and Detection Strategy: for whoever is on call and for whoever changes the detection. The field names in the sheets are those of [`-output ecs`](../alerts.md). The severity of an alert is the highest that its incident has reached, which can come from another rule.

| Rule | Name | ATT&CK | Severities | Sheet |
| --- | --- | --- | --- | --- |
| R1 | `direct-shell` | T1059.004 | low, medium, high, critical | [R1](R1-direct-shell.md) |
| R2 | `relayed-shell` | T1059.004 | medium, high | [R2](R2-relayed-shell.md) |
| P1 | `unearned-privilege` | T1068 | critical | [P1](P1-unearned-privilege.md) |
| P2 | `tampered-credentials` | T1068 | critical | [P2](P2-tampered-credentials.md) |
| P3 | `foreign-code` | T1548.001, T1574 | critical | [P3](P3-foreign-code.md) |
| P4 | `untrusted-program` | T1548.001, T1068 | high, critical | [P4](P4-untrusted-program.md) |
| P5 | `unexpected-helper` | T1068, T1611 | high, critical | [P5](P5-unexpected-helper.md) |
| X1 | `nameless-program` | T1620, T1070.004 | low, medium, high | [X1](X1-nameless-program.md) |
| K1 | `foreign-module` | T1547.006, T1014 | low, medium, high | [K1](K1-foreign-module.md) |
| K2 | `kernel-program` | T1014 | medium, high | [K2](K2-kernel-program.md) |
| A1 | `account-change` | T1136.001, T1098, T1548.003 | low, medium, high | [A1](A1-account-change.md) |
