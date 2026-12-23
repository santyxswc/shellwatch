# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub with the [report form](https://github.com/santyxswc/shellwatch/security/advisories/new) (the repository's **Security** tab, **Report a vulnerability**). Do not open a public issue or pull request for a security problem.

Include the shellwatch version or commit, the kernel version and distribution, how you ran it, and the smallest set of steps that reproduces the problem.

This is a personal project maintained on a best-effort basis. You will get an acknowledgement within 7 days. Fix timelines depend on severity and complexity, and I will keep you informed in the private advisory.

## Supported versions

Only the latest release, and the current `main` branch, receive security fixes.

## Scope

shellwatch runs with high privileges and reads data that any process on the machine can influence, such as file names and command lines.

In scope:

- A local user without privileges gaining privileges, or reading data they could not read before, through shellwatch, its BPF programs or their maps.
- Crashes, hangs or unbounded resource use (memory, CPU, disk) of the sensor caused by the activity of a process without privileges.
- Escape-sequence, control-character or field injection into alerts and logs, for example through process names or arguments.
- A process without privileges silently stopping events from being captured or reported, for instance by flooding the sensor without the loss being made visible.

Out of scope:

- Techniques that evade a detection rule, and false positives. These are ordinary bugs; please open a normal issue.
- Actions of an attacker who already has root or can load BPF programs on the machine.
- Vulnerabilities in the Linux kernel itself. Report those to the kernel security team.
