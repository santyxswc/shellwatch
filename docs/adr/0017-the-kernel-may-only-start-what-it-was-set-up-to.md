---
status: accepted
date: 2026-12-23
---

# The kernel may only start the programs it was set up to start

## Context and Problem Statement

The kernel starts some programs by itself: `modprobe` when it needs a module, the program in `core_pattern` when another one crashes, `request-key`, the release agent of a control group. They run as root, outside any container, and no process asked for them. Which program it is comes from a string in kernel memory.

Whoever can write to that memory needs nothing else. It puts the path of its own script in place of that of `modprobe`, asks for something that no module gives, and the kernel runs the script as root. The string is at a known distance from the start of the kernel, one write is enough, and the process of the attacker is never root. That is why so many exploits end like this. A container that can write to `core_pattern`, or to the release agent of a control group, gets out to its host in the same way, with no bug at all.

No change of credentials gives it away. The program is a child of the kernel, and was root from the start.

## Decision Drivers

* The detection must not depend on how the string was changed: by a bug, through `/proc`, or from a container.
* It must not depend on which of the strings it was, as far as possible.
* Handlers of crashes are different in each distribution, and must stay quiet with no configuration.

## Considered Options

1. Read the strings from time to time and report a change
2. Watch the writes to the files of `/proc` that change them
3. Compare each program that the kernel starts by itself with what it was set up to start

## Decision Outcome

Chosen option: "Compare each program that the kernel starts by itself with what it was set up to start".

**Which executions.** Those of a process whose parent is a thread of the kernel, and that has not executed anything before. The parent is `kthreadd`, or the thread that waits for the program when the kernel wants to know how it ended, as it does with `modprobe`. The second condition matters: `request-key` looks up who can answer and executes that program in its own place, and so does a script that ends in `exec`. That is the choice of the helper and not of the kernel.

**What it was set up to start.** When the sensor starts it reads the settings: `modprobe`, `core_pattern` and `poweroff_cmd` under `/proc/sys/kernel`, `uevent_helper`, the release agents of the old control groups, and the parameters of the few modules that have one. The list is an event of the stream, `helpers`, so a recording has it and a replay compares with the same one. The paths that are written in the source of the kernel and have no setting, such as `/sbin/request-key`, are in the rule.

**The rule.** It is called `unexpected-helper`, or P5. There are two ways to break it:

* The path is not one of those. It is `high`, and `critical` if what runs is a shell or an interpreter, or a script for one: the kernel is set up to start programs, and an exploit starts a script.
* The file belongs to somebody other than root, or somebody else can write it, whatever its path is. It is `critical`. This one is checked at the start of the execution, before any of its code runs, and by the same code as [ADR 0015](0015-code-with-given-privileges-must-be-of-root.md).

**No exceptions.** The settings of the machine are the exceptions: they are read when the sensor starts. A file of exceptions that names this rule is refused, with that explanation.

### Consequences

* Good, because it covers every string of this kind, the ones that are not known here too. A path that was not in any of them is unexpected.
* Good, because the bug does not matter, nor whether there was one.
* Good, because there is no window. What is compared is the program that the kernel is executing.
* Bad, because a setting that root changes after the sensor started raises an alert the first time it is used. A package that handles crashes does that when it is installed. The sensor has to be started again after it.
* Bad, because the string could have been changed before the sensor started. Then the wrong path is the expected one, and only a file that is not of root is reported.
* Bad, because only the path is compared. The words after it in `core_pattern` are not, and `modprobe` with the right ones loads a module from any directory.
* Bad, because nothing is said when the string is changed, only when it is used.

### Confirmation

* `TestAProgramThatTheKernelStartsMustBeOneItWasSetUpTo` changes the path of `modprobe` before and after the sensor starts, with programs and scripts of root and of a user, and asks for a protocol that needs a module.
* `TestWhatAHelperExecutesIsNotTheChoiceOfTheKernel` has a helper execute another program.
* The [escalations](../escalations.md) `overwrite-the-path-of-modprobe`, where the kernel waits for the program, and `overwrite-the-core-pattern`, where it does not. They write to the memory of the kernel, not to `/proc`.

All of them run on every kernel of the matrix.

## Pros and Cons of the Options

### Read the strings from time to time

* Good, because it finds a change that has not been used yet.
* Bad, because an exploit puts the old value back in milliseconds.

### Watch the writes to the files

* Good, because it says who did it.
* Bad, because an exploit does not write to the files. It writes to the memory.

### Compare what is started

* Good, because it looks at the only step that nobody can leave out.
* Bad, because of what comes from settings that are read only once, listed above.
