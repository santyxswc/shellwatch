# What it costs

The same work was done with shellwatch and without it, in turns, and the order was swapped in each round. Measured in December 2026 in virtual machines, with the code after 0.6.0. `make bench` repeats it.

## The work of the machine

The difference is the median of the rounds, and half of the rounds were between the two numbers in brackets. There were 10 rounds with 2 processors and 6 with 8.

| Kernel, processors | Starting programs that do nothing, one after another | Added to each program | Compiling 60 small files of C with `make` |
| --- | --- | --- | --- |
| 5.15, 2 | +3.8 % (+3.3 to +4.5) | 58 µs | +0.3 % (-0.7 to +1.7) |
| 7.3, 2 | +3.5 % (+2.4 to +4.5) | 49 µs | +1.2 % (-0.3 to +3.5) |
| 7.3, 8 | +3.4 % (+3.2 to +3.5) | 50 µs | +0.9 % (-4.4 to +3.5) |

- **The first column is the worst case**, since the sensor works when a program starts and ends, and that load does nothing else.
- **Compiling is closer to real use.** Its difference is so small that some rounds were faster with the sensor. Read it as about 1 %, and not as an exact number.
- Kernel 6.12 was measured too and is not in the table: the computer was busy with something else, and the rounds were too far apart to mean anything.

## As many programs as the machine can start

| Kernel, processors | Programs started each second, at most | Events lost | Processor time of shellwatch, of one processor | Most memory |
| --- | --- | --- | --- | --- |
| 5.15, 2 | 1,656 | 0 of 18,000 | 9 % | 33 MiB |
| 7.3, 2 | 2,251 | 0 of 18,000 | 12 % | 29 MiB |
| 7.3, 8 | 5,875 | 0 of 60,001 | 30 % | 30 MiB |

The rate at which it begins to lose events was not found: these machines could not start programs any faster. Each program is three events, so the last row is about 17,600 events a second. When events are lost they are counted, and [the metrics and an alert say so](alerts.md).

The processor time is that of the shellwatch process. What its programs take inside the kernel is charged to whoever starts the program, and is in the first table and in the next one.

## Each program in the kernel

Mean time of one run, on kernel 7.3 with 2 processors, as counted by the kernel itself:

| When | Program | Mean time |
| --- | --- | --- |
| A process is created | `sw_fork` | 10.0 µs |
| A program starts | `sw_exec` | 7.4 µs |
| A process ends | `sw_exit` | 8.1 µs |
| Credentials are installed | `sw_creds` | 1.2 µs |
| A file is mapped to be run | `sw_code` | 0.07 µs |

The other programs of the sensor take between 0.1 and 2.1 µs. The kernel takes some time to count this, so the count was off in the other measurements.

## The programs that look at the files of the accounts

The [eleventh detection](detections/A1-account-change.md) came after the measurements above. Six of its programs run where every process goes: two at every open of a file, two when a file is closed for the last time, and two at every mapping of a file. Measured on 27 December 2026 on kernel 7.3 with 2 processors, in two runs of 6 rounds, as counted by the kernel itself:

| When | Program | Mean time |
| --- | --- | --- |
| A file is opened | `sw_account_open` and its spare | 85 to 98 ns, and 101 to 117 ns |
| A file is closed | `sw_account_close` and its spare | 55 to 61 ns, and 81 to 91 ns |
| A file is mapped | `sw_account_map` and its spare | 54 to 63 ns, and 54 to 61 ns |

A program that does nothing opens 9 files, closes 11 and maps 16 while it starts, so this is about 5 µs for each program that starts, on top of the 50 µs above. The time that the kernel takes to call each program is not in that count.

The work of the machine was measured with the sensor before this detection and with the one after it, in turns, twice each. The computer was busy with something else, and the rounds were too far apart to tell the two sensors from each other: starting programs cost +0.3 % and +4.3 % before, and +4.8 % and +11.5 % after, and compiling was between -2.8 % and +0.6 % in the four runs. The most programs started each second were 1,839 to 2,080 before and 1,824 to 2,019 after, with no event lost. The most memory went from 31 or 32 MiB to 33 or 34 MiB.

## What this does not say

- These are virtual machines. The numbers of a real one will be others, and the way to know them is to run it there.
- The programs started were small and had few files open.
- Only shellwatch was measured. This is no comparison with other sensors.
