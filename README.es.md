# shellwatch

[English](README.md) | **Español**

Un sensor de seguridad en tiempo de ejecución para Linux construido sobre eBPF. Programas pequeños en el kernel capturan lo que hacen los procesos; un binario estático en Go decide qué significa.

El objetivo es detectar reverse shells y escaladas de privilegios comprobando invariantes del estado del kernel en los puntos que un atacante no puede evitar (exec, fork, un cambio de credenciales), en lugar de reconocer secuencias de llamadas al sistema que tienen una docena de formas equivalentes.

> **Estado: inicial (v0.1).** La tubería funciona de punta a punta: las ejecuciones se capturan en el kernel, se entregan en orden, se graban y se reproducen, y el lado del kernel se prueba en seis series de kernel. Las detecciones se están construyendo encima; mira [hacia dónde va](#hacia-dónde-va). Todavía no se debe confiar en nada de esto para proteger una máquina.

## Pruébalo

Compilar solo necesita Go. El objeto del kernel está dentro del repositorio, así que no interviene ningún compilador de C.

```console
$ make build
$ sudo bin/shellwatch run
08:14:19.415870 exec pid=69 ppid=60 uid=0 euid=0 comm="ls" file="/bin/ls"
08:14:19.424514 exec pid=70 ppid=60 uid=0 euid=0 comm="sh" file="/bin/sh"
08:14:19.441280 exec pid=71 ppid=70 uid=0 euid=0 comm="uname" file="/usr/bin/uname"
```

Toda cadena que viene del sistema vigilado se pone entre comillas y se escapa antes de llegar a la terminal: un nombre de archivo no puede repintar la pantalla ni falsificar una línea.

Graba lo que reporta el kernel y reprodúcelo después, en cualquier máquina y sin privilegios:

```console
$ sudo bin/shellwatch record -o events.jsonl
$ bin/shellwatch replay events.jsonl
$ bin/shellwatch replay -output jsonl events.jsonl
```

Una grabación es JSON Lines con versión de formato, escrita solo en ASCII imprimible, de modo que un nombre de archivo hostil no puede colar en ella una secuencia de escape de terminal ni un carácter que reordene el texto. El lector acepta una línea solo en la forma exacta en que el escritor la produce, y así no queda espacio para que dos herramientas lean la misma línea de forma distinta. `record` nunca escribe a través de una ruta que ya existe. La reproducción pasa por el mismo código que los eventos en vivo, y eso permite probar en CI toda la lógica que está por encima del kernel sin kernel y sin root. Cuando el kernel tuvo que descartar eventos porque el ring buffer estaba lleno, `run` y `record` lo dicen: una salida con huecos no debe parecer completa.

Requisitos para ejecutar: Linux en x86-64, kernel 5.15 o superior con BTF (existe `/sys/kernel/btf/vmlinux`), y `CAP_BPF` más `CAP_PERFMON`, o root. `doctor` los comprueba, y con privilegios además carga los programas, sin engancharlos, para demostrar que el verificador de este kernel los acepta:

```console
$ sudo bin/shellwatch doctor
[ok]   Architecture             x86-64
[ok]   Kernel release           "6.12.123" is 5.15 or newer
[ok]   Kernel BTF               /sys/kernel/btf/vmlinux exists
[ok]   Capabilities             CAP_SYS_ADMIN is effective
...
[ok]   Sensor programs          the kernel verifier accepts them

The sensor can run here.
```

Termina con estado 1 y nombra la comprobación fallida cuando el sensor no puede correr, de modo que un despliegue pueda negarse a arrancar a ciegas en lugar de descubrirlo después.

## Cómo está construido

- **Hechos en el kernel, decisiones en espacio de usuario.** Los programas eBPF leen el estado del kernel en el instante en que algo ocurre, cuando el proceso no tiene ventana para cambiarlo, y lo envían. Qué es legítimo, qué es una excepción y cómo se correlacionan las cosas se decide en Go, donde se puede probar y cambiar sin pelear con el verificador. [ADR 0003](docs/adr/0003-kernel-user-boundary.md)
- **Invariantes en puntos de paso obligado, no secuencias de syscalls.** Ningún programa se engancha a un tracepoint de llamada al sistema. Esos no ven las llamadas de 32 bits en x86-64 ni las operaciones hechas por io_uring, y toda secuencia tiene equivalentes. [ADR 0002](docs/adr/0002-invariants-not-sequences.md)
- **La identidad de un proceso es su pid más su tiempo de arranque.** El kernel reutiliza los pid; el par es único mientras la máquina esté encendida.
- **Un solo anillo ordenado.** Los eventos viajan por un ring buffer de BPF compartido por todas las CPU, que conserva un único orden global, y las pérdidas se cuentan por tipo de evento.
- **Un objeto del kernel reproducible.** El objeto embebido en el binario lo construye un compilador fijado a partir de cabeceras fijadas, y CI lo reconstruye y falla ante cualquier diferencia. [ADR 0005](docs/adr/0005-reproducible-kernel-object.md)

Todas las decisiones están en [docs/adr](docs/adr/README.md).

## Kernels probados

Los programas del kernel se cargan y se ejercitan dentro de máquinas virtuales, en cada pull request, en estos kernels:

| Serie | Versión probada el 23 dic 2026 |
| --- | --- |
| 5.15 | 5.15.221 |
| 6.1 | 6.1.196 |
| 6.6 | 6.6.166 |
| 6.12 | 6.12.123 |
| 6.18 | 6.18.70 |
| 7.3 | 7.3.10 |

Son los kernels estables de kernel.org que publica [cilium/ci-kernels](https://github.com/cilium/ci-kernels), más el kernel del propio runner de CI. Solo se declara soportado lo que esta matriz prueba; los kernels de distribución, con sus propios parches, todavía no están en ella. [ADR 0001](docs/adr/0001-supported-kernels.md)

## Hacia dónde va

| Detección | Qué se comprueba | Estado |
| --- | --- | --- |
| Shell directa | En cada exec y fork: si la entrada, la salida o el error estándar son un socket de red, se llame como se llame el binario | planeada |
| Shell retransmitida | Un intérprete que lee órdenes de una tubería, FIFO, socketpair o pty cuyo otro extremo lo tiene un proceso con una conexión de red | planeada |
| Root sin camino legítimo | Una transición a uid 0 que no es el exec de un binario setuid ni un cambio que las credenciales anteriores permitían | planeada |
| Integridad de credenciales | Credenciales que cambiaron sin pasar por el camino del propio kernel | planeada |
| Código ajeno en un proceso setuid | Un proceso setuid de root que mapea o ejecuta un archivo que no pertenece a root | planeada |

Junto a las detecciones: una matriz de evasión que registra, técnica por técnica, qué se le escapa al sensor; una comparación con Falco, Tetragon y Tracee sobre el mismo conjunto de ataques; y el costo medido por evento.

## Limitaciones hoy

- Solo se reportan ejecuciones, con la ruta tal como se le pasó a `execve` (puede ser relativa) y todavía sin argumentos.
- Solo x86-64, y el kernel debe exponer BTF.
- Un atacante que ya es root puede detener el sensor o desenganchar sus programas. Es un sensor, no una garantía.

## Desarrollo

```console
$ make test                  # pruebas unitarias, sin privilegios
$ make test-vm KERNEL=6.12   # carga y ejercita los programas del kernel en una VM
$ make generate              # reconstruye el objeto del kernel tras tocar bpf/
$ make lint
```

`make test-vm` usa [vimto](https://github.com/go-vimto/vimto) y QEMU para arrancar el kernel pedido sobre el sistema de archivos del host; con KVM una corrida tarda unos segundos. `make generate` y la comprobación de formato de C corren dentro de la imagen de `build/`, así que solo necesitan Docker. Mira [CONTRIBUTING.md](CONTRIBUTING.md).

## Uso responsable

Corre herramientas de ataque solo en máquinas virtuales desechables que sean tuyas, y corre el sensor solo en sistemas que estás autorizado a vigilar. Acceder a sistemas o interceptarlos sin permiso es delito en casi todas partes; en Colombia, la Ley 1273 de 2009.

## Licencia

El espacio de usuario está bajo [Apache-2.0](LICENSE). Los programas eBPF de `bpf/` tienen doble licencia `GPL-2.0-only OR BSD-2-Clause`, porque el kernel solo deja que programas compatibles con la GPL llamen a los helpers que necesitan. Las cabeceras de `bpf/include` y `bpf/vmlinux` vienen de otros proyectos y conservan sus propias licencias. [ADR 0004](docs/adr/0004-licensing.md)
