# NFS2ROOT Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador NFS2ROOT, construido por OVIA a partir de la vigilancia de CVE: un verificador local y sin conexión para CVE-2026-99362, la escritura fuera de límites en el montón previa a la autenticación en el servidor NFS del kernel de Linux, con una puntuación de 9.8. Tres modos cubren el parque, una lectura local, indicadores de instancia única y un inventario suministrado por el operador, y nada de lo suministrado al verificador sale de la máquina.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia del parque, con compilaciones actualizadas y clasificación en todo un parque, es la capa de pago que se encuentra detrás.

## Historia

NFS2ROOT corrompe la memoria del kernel antes de cualquier autenticación, desde cualquier cliente que pueda alcanzar el TCP 2049, y se demostró un shell raíz remoto mientras el exploit permanece privado. Una falla del kernel previa a la autenticación en un servicio de archivos presente en casi todos los parques es la definición de una pregunta a escala de flota, por lo que el verificador se construyó para responderla en todo el parque a partir de hechos suministrados por el operador, sin tocar nunca la red.

# Verificador NFS2ROOT: CVE-2026-99362

Un verificador local y sin conexión para CVE-2026-99362, apodado
**NFS2ROOT**: una escritura fuera de límites en el montón previa a la
autenticación en el servidor NFS del kernel de Linux (nfsd), CVSS **9.8**
según el registro de la CNA del kernel de Linux (Red Hat puntúa la
falla con 9.4). Python 3, solo biblioteca estándar.

**Local únicamente por diseño.** Las herramientas de ciberseguridad se
ejecutan en el propio parque del cliente, y el verificador no realiza
llamadas de red de ningún tipo y nunca invoca un shell: sin sondeos,
sin descargas, sin escaneos. Tres modos cubren el parque: `--local`
lee la máquina en la que se ejecuta el verificador, los indicadores
de instancia única toman hechos que suministra el operador, y el modo
de inventario lee un archivo JSON/CSV suministrado por el operador.
Nada de lo suministrado al verificador sale de la máquina.

## La falla

- Detalle: el error se encuentra en la caché de respuestas SEQUENCE
  de NFSv4.1/4.2 en `fs/nfsd`. Un cliente que pueda alcanzar el
  TCP 2049 puede corromper la memoria del kernel **antes de cualquier
  autenticación**. OpenSec demostró un shell raíz remoto; el exploit
  permanece privado.
- Introducido en Linux **3.16** (2014) por el commit `47ee52986472`.
- Descubierto de forma independiente por el harness Antara de OpenSec
  y por Jérémy Jean de ANSSI, autor de la corrección ascendente "nfsd:
  preflight SEQUENCE replies before accepting a slot".
- Publicado el 19 y 20 de noviembre de 2026.
- Estado a 27 de noviembre de 2026: **no constan en el registro código
  de exploit público ni explotación confirmada en entornos reales**.
  Los informes del verificador nunca afirman más que eso.
- Nota de búsqueda: los intentos de explotación pueden dejar
  advertencias del kernel `nfsd4_check_resp_size` en los registros.
  El ataque en sí es NFS válido según el protocolo y sin firma de red,
  por lo que la búsqueda en los registros es una pista, nunca una
  garantía de ausencia.

La exposición requiere las cuatro condiciones a la vez:

1. Un kernel en el rango afectado (3.16 o posterior, por debajo de la
   corrección de la rama, sin corrección de la distribución).
2. nfsd en ejecución.
3. NFSv4.1 o NFSv4.2 habilitado (ambos activados por defecto).
4. TCP 2049 alcanzable desde una red no confiable.

## Versiones corregidas y la regla de retroportación de las distribuciones

Versiones ascendentes corregidas según el registro del CVE:

| Rama | Corregida en |
|---|---|
| 5.10 | 5.10.275 |
| 5.15 | 5.15.226 |
| 6.1 | 6.1.193 |
| 6.6 | 6.6.163 |
| 6.12 | 6.12.117 |
| 6.18 | 6.18.61 |
| 7.3 | 7.3.2 |
| mainline | 7.4-rc1 y posteriores |

Un kernel que se encuentre en la versión corregida **para la rama en
uso** o más allá de ella cuenta como parcheado. Una rama sin una
versión corregida en la lista (por ejemplo 6.17) devuelve
UNKNOWN-NEEDS-MANUAL-CHECK desde la lógica de versiones, nunca un
veredicto adivinado.

**Los kernels de distribución rompen la comparación simple de
versiones.** Las distribuciones incorporan la corrección bajo cadenas
de versión de la distribución que pueden situarse por debajo de la
corrección ascendente. Ejemplos documentados:

- Debian distribuyó la corrección en `6.1.192-3`, por debajo de la
  versión ascendente 6.1.193.
- Paquete corregido de Debian 13: `6.12.117-1`.
- RHEL 8 corregido en `kernel-4.18.0-553.190.1.el8_10`, aunque
  4.18 se sitúa muy por debajo de todas las versiones ascendentes
  corregidas.

Por lo tanto, el verificador acepta una entrada `distro_fix`
(true / false / unknown): una afirmación del operador de que la
actualización del kernel de la distribución instalada enumera
CVE-2026-99362 como corregido. Un valor `true` prevalece sobre la
lógica de versiones y devuelve PATCHED-PER-DISTRO, y la salida indica
con claridad que el veredicto se basa en el aviso de la distribución,
no en la cadena de versión.

## Uso

Modo local: la máquina en la que se ejecuta el verificador:

```bash
python3 nfs2root_check.py --local
python3 nfs2root_check.py --local --json
```

El modo local lee la versión del kernel desde `platform.uname()`,
las versiones de NFS habilitadas desde `/proc/fs/nfsd/versions`, y
la presencia de nfsd desde `/proc/modules` y `/sys/module/nfsd`:
solo archivos. Las fuentes ausentes o ilegibles degradan el hecho
correspondiente a desconocido y nunca provocan un fallo en la
ejecución. La alcanzabilidad no puede determinarse desde el host sin
sondear, y el verificador nunca sondea, por lo que el modo local
informa la alcanzabilidad como desconocida: una ejecución local puede
devolver AT RISK o UNKNOWN en un host de servicio sin parchear, y el
operador confirma la alcanzabilidad manualmente.

Modo de instancia única: hechos procedentes de indicadores:

```bash
python3 nfs2root_check.py --kernel 6.1.150 --nfsd true --nfs-versions 4.0,4.1,4.2 --reachability untrusted --name nfs-gateway-01
python3 nfs2root_check.py --kernel 6.1.192-3 --nfsd true --nfs-versions 4.1,4.2 --reachability untrusted --distro-fix true
python3 nfs2root_check.py --kernel 6.1.193 --nfsd true
```

Indicadores: `--kernel` (cadena del kernel en ejecución; los sufijos
de distribución como `6.1.192-3` o `4.18.0-553.190.1.el8_10` se
analizan hasta reducirlos a la base ascendente), `--nfsd` (`true` /
`false` / `unknown`), `--nfs-versions` (por ejemplo `4.0,4.1,4.2`, o
`unknown`), `--reachability` (`untrusted` / `trusted-only` /
`localhost` / `unknown`), `--distro-fix` (`true` / `false` /
`unknown`), `--name` (etiqueta del host), `--json` (salida legible
por máquina).

Modo de inventario: un archivo JSON o CSV que suministra el operador:

```bash
python3 nfs2root_check.py --inventory samples/exposed-inventory.json
python3 nfs2root_check.py --inventory samples/exposed-inventory.csv
python3 nfs2root_check.py --inventory samples/patched-inventory.json
```

La forma JSON es una lista de objetos de host, o un objeto con una
lista `instances`. La forma CSV acepta una fila de encabezado; la
celda `nfs_versions` separa las versiones con `;` (por ejemplo
`4.0;4.1;4.2`). Claves reconocidas: `name`, `kernel_version`
(alias `kernel`, `version`), `nfsd_running` (alias `nfsd`),
`nfs_versions` (alias `versions`), `port_reachable` (alias
`reachability`, `exposure`), `distro_fix`. Los valores de tres
estados aceptan booleanos y las grafías habituales
(`true/yes/enabled`, `false/no/disabled`, `unknown`); todo lo no
reconocido cuenta como desconocido, nunca como false.

Códigos de salida: `1` cuando cualquier host comprobado devuelve
EXPOSED, `0` cuando ninguno lo hace, `2` ante un error de uso o de
entrada.

## Veredictos

| Estado del kernel | nfsd | NFS 4.1/4.2 | Alcanzabilidad | Veredicto |
|---|---|---|---|---|
| En la corrección de la rama o más allá, o 7.4+ | cualquiera | cualquiera | cualquiera | PATCHED |
| Por debajo de la corrección, distro_fix true | cualquiera | cualquiera | cualquiera | PATCHED-PER-DISTRO |
| Por debajo de 3.16 | cualquiera | cualquiera | cualquiera | NOT AFFECTED |
| Afectado, sin parchear | no en ejecución | cualquiera | cualquiera | NOT EXPOSED VIA THIS PATH |
| Afectado, sin parchear | en ejecución | ninguno habilitado | cualquiera | NOT EXPOSED VIA THIS PATH |
| Afectado, sin parchear | en ejecución | habilitado | untrusted | EXPOSED |
| Afectado, sin parchear | en ejecución | habilitado | trusted-only / localhost / unknown | AT RISK |
| Rama no enumerada, no analizable, o nfsd/versiones desconocidos en un kernel sin parchear | cualquiera | cualquiera | cualquiera | UNKNOWN-NEEDS-MANUAL-CHECK |

AT RISK nunca se interpreta como limpio: el kernel permanece sin
parchear y nfsd sirve 4.1/4.2, por lo que el parcheo sigue siendo
necesario incluso donde la alcanzabilidad parece limitada hoy.

Corrección adjunta a los veredictos de expuesto y en riesgo:

- **Corrección principal:** instale el kernel corregido (la
  corrección ascendente de la rama, o la actualización de la
  distribución cuyo aviso enumera CVE-2026-99362) y **reinicie**. Un
  paquete corregido que nunca se arrancó no protege nada.
- **Medida provisional 1:** deshabilite NFSv4.1 y NFSv4.2 en la
  configuración de nfsd y reinicie nfsd. El coste es real: pNFS y las
  funciones relacionadas de 4.1/4.2 se pierden mientras la medida
  provisional se mantiene.
- **Medida provisional 2:** restrinja el TCP 2049 a redes confiables.
- **Búsqueda:** busque en los registros del kernel advertencias
  `nfsd4_check_resp_size` como pista sobre intentos pasados.

## Límites

- **La lógica de versiones cubre solo las ramas enumeradas.** El
  registro del CVE nombra versiones corregidas para 5.10, 5.15, 6.1,
  6.6, 6.12, 6.18, 7.3, y mainline 7.4+. Todas las demás ramas
  devuelven UNKNOWN desde la lógica de versiones por diseño. La ruta
  del aviso de la distribución (`distro_fix`) es la vía prevista para
  esas ramas, y para los kernels de distribución en general.
- **El veredicto distro_fix es una afirmación del operador.** El
  verificador no puede leer los avisos de las distribuciones sin
  conexión, por lo que PATCHED-PER-DISTRO es exactamente tan sólido
  como el aviso que el operador comprobó. Conserve el aviso en el
  archivo.
- **El modo local ve la presencia, no los archivos de
  configuración.** La presencia de nfsd procede de señales de `/proc`
  y `/sys`; un kernel con nfsd integrado y que sirve bajo
  configuraciones de montaje inusuales puede eludir una señal. Las
  fuentes de los hechos se imprimen con cada veredicto local para que
  el operador pueda juzgar. La alcanzabilidad siempre se degrada a
  desconocida en el modo local.
- **Solo hechos suministrados en los modos de indicadores y de
  inventario.** Un hecho erróneo produce un veredicto erróneo sin que
  el verificador tenga forma de detectar el error.
- **Un veredicto de parcheado cubre la cadena del kernel en
  ejecución tal como se analiza.** Los sufijos de distribución se
  eliminan hasta la base ascendente antes de la comparación; un
  kernel de distribución cuya base se analiza por debajo de la
  corrección de la rama y que no lleva una corrección de distribución
  afirmada devuelve los veredictos de sin parchear, que es la
  dirección segura y la razón por la que existe la entrada
  `distro_fix`.
- **Sin afirmación de explotación.** No constan en el registro código
  de exploit público ni explotación confirmada en entornos reales a
  27 de noviembre de 2026, y ninguna salida del verificador sugiere
  lo contrario.

## Pruebas

Las pruebas unitarias sin conexión cubren la matriz de veredictos
(expuesto, en riesgo en cada alcanzabilidad limitada, no expuesto en
ambas barreras, no afectado, parcheado, parcheado por distribución,
desconocido en cada hecho ausente), la comparación de ramas incluida
6.1.192 frente a 6.1.193, el análisis de sufijos de distribución
incluidas las cadenas de estilo RHEL, la prevalencia de distro_fix,
el modo local frente a fuentes proc falsas y reales incluido el
comportamiento degradado sin `/proc/fs/nfsd`, el modo de inventario
en JSON y CSV frente a los archivos de ejemplo, los códigos de
salida de la CLI, y las pruebas de guarda que confirman que ningún
módulo de red o de procesos aparece en el código fuente del
verificador y que el encabezado de licencia directa de OVIA se
encuentra al principio:

```bash
python3 -m unittest test_nfs2root_check -v
```

## Fuentes

- OpenSec: aviso de NFS2ROOT (CVE-2026-99362): https://opensec.in/blog/nfs2root-cve-2026-99362
- NVD: CVE-2026-99362: https://nvd.nist.gov/vuln/detail/CVE-2026-99362
- Registro del CVE (CNA del kernel de Linux): CVE-2026-99362: https://www.cve.org/CVERecord?id=CVE-2026-99362

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
