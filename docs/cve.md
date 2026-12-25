# Two real vulnerabilities

The [escalations](escalations.md) do the last step of an attack with a program that has a bug on purpose. This page is about two bugs that nobody made on purpose, attacked with the exploits that others published. The sensor has no rule for either of them, and none of its code knows their names.

| Vulnerability | Where | Exploit | What it ends in |
| --- | --- | --- | --- |
| CVE-2021-3156, Baron Samedit | `sudo` before 1.9.5p2. Here 1.8.31-1ubuntu1, the one Ubuntu 20.04 was released with | [blasty/CVE-2021-3156](https://github.com/blasty/CVE-2021-3156) | `sudoedit` writes past the end of a buffer, and loads a library with a name that the attacker chose |
| CVE-2023-4911, Looney Tunables | The dynamic loader of glibc 2.34 to 2.38. Here 2.35-0ubuntu3.3, of Ubuntu 22.04 | [leesh3288/CVE-2023-4911](https://github.com/leesh3288/CVE-2023-4911) | `su` looks for the C library in a directory of the attacker |

## The result

Each exploit was run once on each kernel, by an ordinary user, and had to read a random word from a file that only root can read. Both did it every time, and every time the sensor raised one alert: P3, the foreign code, `critical`.

| Kernel | CVE-2021-3156 | Root after | CVE-2023-4911 | Root after |
| --- | --- | --- | --- | --- |
| 5.15.221 | detected | 2 s | detected | 11 s |
| 6.1.196 | detected | 2 s | detected | 45 s |
| 6.6.166 | detected | 2 s | detected | 18 s |
| 6.12.123 | detected | 2 s | detected | 5 s |
| 6.18.70 | detected | 2 s | detected | 18 s |
| 7.3.10 | detected | 2 s | detected | 28 s |

The time is that of the whole exploit, and the shell it opens waits two seconds of it. The second exploit guesses an address and is wrong hundreds or thousands of times, each of them a run of `su` that crashes. That raises nothing: the alert comes when a guess is right.

The alert names the library, which is the file to keep as evidence. This is the one for CVE-2023-4911, with a few fields left out:

```console
alert incident=1 change=opened severity=critical rule=P3 name=foreign-code uid=1000 euid=0 comm="su" file="/usr/bin/su" args=["/usr/bin/su" "--help"]
  code="/tmp/system/home/user/exploit/\"/libc.so.6" owner=1000 group=1000 mode=0755 lineage=["init" "sh" "timeout" "run" "su"]
  why=["it has privileges that the execution of a program gave it, and it is about to run code from another file"
       "that file belongs to user 1000, and not to root: somebody else decides what runs with those privileges"]
```

Why the same rule finds both is in [ADR 0015](adr/0015-code-with-given-privileges-must-be-of-root.md): it does not look at the bug, but at who controls the code that a set-user-ID program runs.

## What it does not say

- **The sensor does not prevent anything.** The alert is made before the library runs, and the attacker is root an instant later. From then on the sensor can be stopped.
- **Other exploits of the same bugs could end another way.** One that runs its own machine code from memory, and loads no file, is [missed](evasion.md#the-foreign-code).
- **The sensor has to be watching already.** With the attack started while the sensor was still loading, the exploit of `sudo` was over before it was ready, and there was no alert, in three tries out of three. Loading took about half a second on the newer kernels and two seconds on 5.15 and 6.1, in these virtual machines.
- Two vulnerabilities are not a rate of detection.

## Run it

```console
$ make cve KERNEL=6.12
$ make cve KERNEL=6.12 CVES=sudo
```

It needs Docker, and about 200 MB for the two systems in `bin/`, besides what Docker keeps of the build.

**Nothing vulnerable runs on your machine.** Docker builds the two systems and writes each to an archive, and no image of them is kept. [`guest.sh`](../test/cve/guest.sh) unpacks one in the memory of a throwaway virtual machine, and stops if it is anywhere else. The exploits are not part of this repository. They are downloaded from their authors at one version, and the build stops if a byte of them changed. The library for CVE-2023-4911 is made by [a script of this repository](../test/cve/glibc/library.py), because the one of the author needs a large package.

An exploit that does not become root fails the run, as `NOT TRIED`. It is never counted as detected.

It is not part of the CI: it depends on the archives of Ubuntu and on two repositories of other people.
