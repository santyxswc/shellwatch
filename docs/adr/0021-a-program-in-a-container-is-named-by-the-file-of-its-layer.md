---
status: accepted
date: 2026-12-24
---

# A program in a container is named by the file of its layer

## Context and Problem Statement

[ADR 0009](0009-exceptions-by-file-identity.md) names a program by the identity of its file. Every container has an overlay of its own, so the same program of the same image is a different file in each, and one that does not exist until the container starts. On the first workstation the sensor ran on, an integration test started an sshd in a container several times a day, each time a new one, with a `high` alert each. No exception could say that this was expected.

How can one be named without trusting a name that the container chooses?

## Decision Drivers

* Whoever controls a container chooses its paths, its process names and often its labels.
* An exception must hold for the next container of the image, and for no other program.
* If somebody changes the program inside a container, the alert must come.
* The sensor talks to no other service, and needs no socket of a container engine.

## Considered Options

1. The path inside the container, together with a pattern for its control group
2. The name or the digest of the image, asked from the container engine
3. A hash of the contents of the program
4. The file in the layer that the overlay shows

## Decision Outcome

Chosen option: "The file in the layer that the overlay shows".

When the file of a process is on overlayfs, the kernel programs also report the file behind it: the one in the upper layer if there is one, and otherwise the one in the first lower layer. An exception matches either identity. Nothing changes in the format of the file: the operator gives the path of the layer on the machine.

Where overlayfs keeps those files differs between kernels, and on most distributions it is a module, so its structures are not in the type information of the kernel. The sensor looks them up when it starts, in the kernel or in the module, and hands the offsets to the programs as constants. A layout it does not know gives no second identity, and never a guess.

### Consequences

* Good, because one entry holds for every container of an image, those to come included.
* Good, because a program that is changed in a container is a copy in the upper layer, another file, and is reported.
* Good, because nothing the container says about itself is believed.
* Neutral, because a user can mount an overlay of their own over a program that is excepted, and it is recognised. It is the same file with the same contents, and that user could run it where it was. The place still has to match.
* Bad, because the path of a layer is long, says little, and is another one when the image is updated.
* Bad, because the service needs `CAP_DAC_READ_SEARCH` while it starts, to reach the directories of the layers. It gives it up with the others.
* Bad, because where overlayfs is a module that is loaded after the sensor started, there is no second identity until it is restarted. The service loads it first.

### Confirmation

`internal/adapters/ebpfsource/overlay_kernel_test.go` mounts two overlays on one layer, on every kernel of the matrix. One exception covers the program in both. After a write in one of them that one is reported and the other is not.
