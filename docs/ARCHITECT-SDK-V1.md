# LOXI-37 / LOXI-75 / LOXI-62 — Architect SDK

Biblioteca Rust agnóstica a dominio. El nombre histórico del archivo no define
una variante del protocolo: se usa únicamente el contrato Core aprobado.
Core Git rev `2a3c70f922e6e23b1352fc591cf28d41969c605f` (tree
`149b3088908c91c746115c21d6c8be3bf450462c`); Orchestrator Git rev
`00f00bfe0cbb725fec0e3dab828e91db81671eb6` (tree
`1be11dabc7e1195e84e15ec8ae3b32977af19fef`) **sólo dev-dependency**.
Cargo.lock fija las revisiones; serde/serde_json y getrandom se usan directamente
en las mismas versiones ya fijadas para JSON estricto y handles aleatorios.
No nuevo codec wire, bridge legacy ni servicio. La lógica de un dominio (IA u otro), selección de modelo,
planificación, cobro y ejecución física no forman parte del SDK.

## 1. Autoridad y selección

El integrador suministra `DomainAuthority` y `GridTransport` autenticados,
no construibles desde mensajes arbitrarios de un cliente. `DomainRegistry`
contiene identidad de Grid, epoch de autoridad, revisión de registro,
DomainPolicy, pares ProfileIdentity/Manifest, UTC y watermark de completitud
de revocación. SDK comprueba estructura, allowlists y binding del manifest,
identidades únicas, política, horizonte y continuidad de vistas. Un retroceso
o fuente inválida cierra la vista local hasta evidencia suficientemente fresca.
El host autentica completitud, tiempo y política; este control en memoria no
sustituye custodia/monotonicidad durable ni autenticación real.

El host autentica la credencial opaca como owner estable y sesión vigente,
emite OwnerGrant exacto y, separadamente, contexto y firma Admission. La firma
recibe la oferta seleccionada y propuesta autenticada exactas; el host debe
revalidar consentimiento, owner, sesión, policy, scope y revocación. Grant IDs
son únicos por issuer estable entre dominios, claves, sesiones y reinicios.
No se exponen claves privadas ni secretos de recuperación. El transporte
autentica Grid, endpoint y respuestas; no hay fallback ni retry automático.
Las comprobaciones estructurales SDK no autentican una firma por sí mismas:
Grid comprueba criptografía, evidencia de Node, inventario, cuotas y autoridad.

`prepare(credential, request_id, requirement)` deriva el owner de
autenticación y conserva RequestId, dominio y requirement exactos. Core
comprueba operación, perfil, manifest, capacidades, recursos, políticas y
schema. Se mantiene FreeOnly, sin introducir pagos.
`discover(credential, task)` llama sólo a catalogue con grant fresco y devuelve
todas las ofertas exactas elegibles en el orden de Grid, no la primera ni una
preferencia del SDK. Valida profile, operación, capacidades completas,
duración, continuación, recursos, revisión, epoch, manifest, vigencia y límites.
Consulta sin propuesta, hold, nonce consumido ni dispatch. No promete recursos.
Oferta es un candidato no firmado, no prueba de procedencia ni autorización;
Grid reevalúa la preimagen explícitamente elegida y su elegibilidad.

`submit(credential, task, &offer)`:
- Consulta entry exacta autenticada antes de exigir oferta/tarea viva. Existing
  es sólo lectura, incluso con oferta vencida o estado histórico Unknown,
  sin consumir grant ni nueva admisión. Unauthorized no se interpreta como
  Conflict ni informa existencia ajena. Ausencia no es prueba de no efecto.
- Si no existe entrada, valida tarea viva y selección, obtiene contexto de
  Admission, llama propose con la misma oferta, sin recatalogar/reseleccionar.
  Antes de sign y después, comprueba owner/sesión frescos, key, grant y
  requirement digest, profile, operation, duration, continuation, capabilities,
  placement completa, policy digest, offer digest, límites de recursos y
  Dd exclusivo acotado por credenciales, sesión, oferta, ventana y revocación.
  Cualquier discrepancia impide avanzar; el signer recibe ambas preimágenes.
- Grid admite firmados bajo su autoridad y journal, con revalidación de
  disponibilidad al asignar. Sólo un Pending nuevo y Hold::bind exacto
  permiten pasar a confirm_once, tras otra revalidación de host/owner.
  Sólo Confirmed permite intentar dispatch_once después de nueva revalidación;
  Grid exige su snapshot fresco y durable de confirmación, persiste intent
  antes de entrega. El SDK no crea role5/6/7, ni un permiso de inicio.
- Dispatched(correlation) significa entrega aceptada por Grid, no ejecución
  física. Existing, Conflict, CredentialReplay y Denied son outcomes reales
  de admisión; Conflict/replay de mutación no se fabrican desde entry.
  Respuesta perdida o inválida de admit => Uncertain(None); error tras hold
  correlacionado, confirmación no positiva o dispatch incierto =>
  Uncertain(Some(correlation)). No libera, repite, sustituye oferta ni crea
  otra solicitud. El integrador debe resolver incertidumbre con la misma
  identidad y autoridad. Un fallo de transporte posterior a posible efecto
  se representa como Uncertain. No hay tiempo universal de ejecución: Dd
  sólo delimita inicio autorizado; el cap es opcional y depende de contrato
  y política de proveedor, con ancla y autoridad física de Node.

Grid PR7 mantiene exacta la oferta original aunque avance 1 ms el reloj:
no reconstruir offer al proponer. Sus gates UTC/monotónico, ProviderPolicy,
revocación y custodia son obligatorios. La vista SDK no duplica esos gates.

## 2. Estado, cancelación, settlement y recovery

`status` obtiene JournalEntry exacto con autoridad owner y sesión lógica Grid
original frescas; no requiere que perfil ni ventana histórica sigan vigentes.
`cancel` permite autoridad owner fresca de una sesión actual autorizada y solicita cancelación
autorizada y nunca prueba parada/liberación. `Mission` agrupa 1..64 tareas de
owner/dominio idénticos, sin duplicados ni efectos implícitos; errores de
consulta no equivalen a ausencia.
`SettlementTransport::read_owner` adapta la lectura atómica autenticada
de Grid: entry, correlation y proof/receipt firmados si existen. SDK
correlaciona lease/key/semantic digest/epoch y estado, valida el proof exacto
con SettlementReceipt::matches_proof; devuelve digest opaco de resultado sólo
desde TerminalAck. No fabrica proof desde estado ni autoriza publicación.
Un terminal sin receipt o una correlación conocida sin entry es incertidumbre.
`validate_terminal` usa ReleaseRecords originales y wrappers Core firmados
ya autenticados para comprobar estructura, no verifica firmas fuera de Grid.

`RecoveryHistory` conserva TaskRequest, SignedAdmission, Hold, role5 original,
confirmación original (y role13 + binding original si fence), intent, start
y role14 exacto cuando exista. `RecoveryAuthority` autoriza recuperación
fresca independiente aun si owner/credencial inicial ya no son vigentes.
`RecoveryTransport` accede a RecoveryCustody externa por la correlación:
el secreto original nunca se extrae de assignment ni se incluye en esta API.
Antes de autorizar una mutación, `read_settlement` consulta el par atómico
proof/receipt original de Grid mediante una autoridad de lectura vigente e
independiente para esa correlación (por ejemplo el canal autenticado del
worker original con `ReadScope::WorkerSettlement` y `ReadAuthority`).
La posesión del historial, un grant owner o un RecoveryBinding no concede
ese scope. Ausencia autenticada permite continuar la recuperación; denegación,
falta de fuente o evidencia contradictoria devuelven Uncertain sin mutación.
Si ya hay settlement, el SDK valida proof/receipt y ReleaseRecords históricos,
sin revalidar como permiso vivo la firma original ni volver a firmar/settle.
Conserva en RecoveryHistory el binding exacto del intento de settlement antes
de enviarlo; el integrador debe retener los preimages originales y obtenerlos
de custodia auténtica al reiniciar. Si falta un preimage necesario para
validar role10, retorna Uncertain. No se incluye persistencia o autoridad real.
Recupera role6 original perdido o usa fence role13 real; recupera y registra
role14 original perdido bajo autorización de consulta None, sin inferir
no-efecto por ausencia. Tras obtener evidencia exacta vuelve a autorizar
con digest Some del wrapper (o confirmación recién recuperada).
Role10 Reconciliation o role11 NoDispatchProof positivo, ReleaseRecords
exactos, política/tiempo actuales y settlement firmado son necesarios.
La prueba directa de no-efecto tras fence conserva binding histórico del
fence; recuperación confirmada usa binding fresco y secreto original.
SDK no firma stop ni fabrica evidencia, reemite start, cancela
implícitamente o libera por timeout. Cualquier pérdida de respuesta requiere
resolver el historial autorizado; ninguna mutación se reintenta internamente.

## 3. Datos y resultado

`DataPlane<G: LiveDataGate>` valida estructura Core y correlaciones de los
wrappers originales de grant/admission/confirm_request/confirmation/intent/
start/barrier. Sólo refs exactas de parámetros/inputs y DataTarget tipado;
scope/purpose/audience, cap y fase firmados. Read verifica longitud y SHA-256
sobre bytes originales; stage verifica contenido y tamaño antes de delegar.
Límite local configurable de 1..16 MiB, no streaming.
PreBarrierRead requiere ausencia de role14 y sólo read; FirstEffectRead
requiere wrapper exacto role14 y sólo read, no permiso cacheado; Active
requiere role14, aceptación real del primer efecto y scope fresco. SDK
comprueba los bindings históricos, no deduce aceptación de wrapper o reloj
suministrado. Dd/ventana inicial no limitan universalmente Active. Cap Some
se aplica desde ancla real; None no crea un deadline global. Las credenciales
de cada efecto siguen teniendo horizonte exclusivo y revocación fresca.

`LiveDataGate` es obligatorio, sin implementación por defecto; issue/read/
stage/publish son operaciones completas hacia la frontera privilegiada real,
no autorización booleana ni callback con vista/permiso reutilizable. No
hay un provider invocable directamente por SDK. El adapter de integración
llama Grid::issue_local_ticket, read_local, stage_local y publish_local
del pin exacto. EffectAuthority/EffectRecords deben revalidar originales,
selección, registro, policy, revocación, peer y custodia real bajo la frontera
serializada; EffectAccess::mediate debe invocar cada efecto una vez o negar,
sin llamadas remotas, bloqueantes o reentrantes. La autoridad única Node
conserva consumo durable, continuidad, ambos relojes, replay y cuota.
Grid también comprueba sus claims y correlación; SDK no implementa otro
ledger, ni usa Hold como autoridad viva. Ausencia de autoridad fiable deniega;
error posterior a posible efecto es incertidumbre, nunca retry.
StageWrite es privado, no ACK. `publish` exige SignedResultCommit separado
y el result_target exacto del requirement, payload y staged custody reales;
sólo Active bajo gate y autorización actual, no un permiso por stage previo.
No libera hold ni identifica automáticamente result digest con hash de bytes.

## 4. Consumo genérico LOXI-62

`ConsumerSession` compone un Architect existente y una route exacta por dominio,
Architect service, Grid/epoch y audiencia. El integrador compone varias
sesiones explícitamente; el SDK no elige dominio, proveedor, operación ni oferta.
`ConsumerAuthority` amplía la misma frontera privilegiada de DomainAuthority;
sin implementaciones por defecto. Cada callback autentica su propósito exacto,
registro, identidad y consentimiento. `ConsumerAccess` contiene digest del
registro exacto y digest estable del scope/consentimiento común a los handles
de catálogo/prepare/offers/submit; cada propósito se autoriza por separado.
La fuente debe garantizar revisión/generación y muestras UTC/mono no regresivas,
incluida continuidad entre reinicios. La sesión local no sustituye ese control.

`operations(First(filter))` consume únicamente registros autorizados y
verificados de la vista DomainRegistry; AND exacto, domains vacío no autoriza
ninguno. Un registro liga ProfileIdentity/Manifest, definiciones exactas y
proyección opcional. Cada página <=16 entradas, snapshot <=1024, 128 handles
activos y 1 MiB de definiciones/proyecciones por página. Orden técnico estable,
sin ranking; Next sólo permite el offset original; handles aleatorios no
transferibles y descartados al reinicio. Expiraciones exclusivas UTC/mono,
sin reanclar límites al consultar. Cambios de registro, política o scope
invalidan handles. Availability siempre Unknown; sólo discovery de un TaskRequest
puede ofrecer candidatos exactos de Grid.

Para recorrer un snapshot grande, conservar explícitamente sólo los handles
de operación que aún se quieran usar y llamar
`discard_operations(credential, &[Handle])` con los restantes antes de Next.
El lote de 1..128 handles distintos se autoriza con el scope actual de
catálogo, misma sesión y vigencia UTC/mono; se valida entero antes de quitar
ninguno. Un handle ausente, ajeno, expirado o de otro tipo deniega el lote sin
revelar cuál. No se descartan snapshots/cursors/prepared/offers ni se toca el
estado de tareas. El límite de 128 es simultáneo: si no hay espacio, Next
devuelve Limit sin avanzar el cursor. Tras descarte explícito se puede usar
el mismo cursor vigente; una página exitosa consume exactamente ese cursor.
La emisión de página es atómica, contabiliza la plaza del cursor consumido
y no publica handles parciales ante error. Los handles retenidos permanecen
válidos bajo el scope original; no se reciclan slots como tokens, no se
recatalogan filas ni se renueva el snapshot para avanzar.

Definiciones: 1..65536 bytes UTF-8 exactos sin BOM/NUL/CR y con LF final,
SHA-256 de los bytes íntegros. El registro autentica los codecs/validadores;
SDK no interpreta la definición como código. Cada schema de Manifest.inputs
requiere al menos un ref del mismo dominio y definición; parámetros presentes
si y sólo si Manifest.parameters. La proyección JSON opcional <=32 KiB usa
serde_json RawValue y detección de claves duplicadas antes de validar el
subconjunto cerrado: object properties/required/additionalProperties:false,
array items/maxItems<=32, string maxLength<=8192, integer min/max en rango
exacto JS, boolean/null, enum escalar y oneOf disjunto. Límite de 8 niveles
y 256 nodos de esquema/Fields, 64 propiedades/enum, 16 ramas y descripción
<=512 unidades UTF-16. Enteros decimales canónicos; sin coerción, URL/$ref,
defaults ni extensiones. La proyección no reemplaza el codec del dominio.

`prepare` valida estructura antes de llamar al puerto `prepare_data_once`.
Éste debe persistir el intento exacto y comprobar propiedad/bytes/consentimiento
de refs y materialización única de Fields, sin entrega al módulo. Una ref
cross-domain se rechaza; conversión real previa exige autorización de origen
y destino, nueva ref de destino, sin relabel. Sin autoridad o storage se deniega.
El SDK delega en Architect.prepare y preserva original TaskRequest, route,
sesión lógica original y registro/manifest/profile/definiciones auténticos
en el registro de petición existente antes de submit. `offers` usa discover;
`submit` selecciona un handle ligado a la tarea exacta, persiste intento
original mediante begin_submit y usa el mismo flujo de Architect, revalidando
scope y clocks en cada borde. No segundo ledger ni nueva admisión por pérdida
de ACK. Begin_submit debe denegar posibles mutaciones previas durables.

Consulta histórica por TaskRequest y route originales, sin handles ni perfil
vivo. Nuevo proceso/login sólo puede leer cuando la autoridad real reautentica
misma sesión lógica Grid original aún autorizada; no se reusa credencial ni se
renueva sesión automáticamente. Distinta sesión lógica no autoriza lectura,
pero puede solicitar cancelación explícita del original con consentimiento
actual. Status usa el read_owner atómico común para recuperar correlación tras
ACK perdido; el estado por sí solo no prueba stop/release. Bajo el mismo
ConsumerPurpose::Status y autorización fresca antes y después de la lectura,
HistoricalStatus.settlement proyecta únicamente evidence y settled_ms del
receipt original validado, y has_result_digest indica si el TerminalAck
original contiene un digest. None no implica cese/liberación; evidencia ausente
o contradictoria conserva los errores del helper. No exige PublicationAuthority
ni permiso Result, no lee storage ni revela receipt/proof/digest/ref/bytes
adicionales. El flag no es prueba de publicación ni autorización de contenido.
Begin_cancel persiste el intento explícito
en el registro de control existente antes de delegar al SDK. Cancel es petición, no cese; nunca repetir
una petición incierta. Si faltan fuentes reales, Unavailable/Unauthorized/
Uncertain, sin nueva delegación. No se exige renovación periódica para continuar
ejecución ya autorizada.

`result` obtiene settlement auténtico mediante el mismo helper y sólo verifica
publicación con `PublicationAuthority::read_published` de LOXI52. El puerto
debe acreditar, bajo autorización histórica independiente, firma original,
consumo durable exitoso del commit y publicación efectiva en target original;
la evidencia está ligada a replay key, digest wrapper, target, ref íntegra y
correlación y UTC autenticado de publicación original, con las preimágenes
originales autenticadas. SDK comprueba
profile/manifest/placement, original grant/admission/hold/role5/6/7/14,
ACK/receipt, commit y target, Manifest.output.permits, ACK.result=ref.content
y bytes/hash/longitud. No llama publish ni bind(now) como permiso histórico.
Límite local de lectura <=16 MiB, acotado también por manifest; sin streaming.
Sin prueba positiva o preimágenes exactas, publication=None y error separado
de settlement válido. Nunca se presenta un commit o ACK aislado como prueba
de publicación. No adapter real de LOXI52 incluido, ni prueba de ejecución física.

## 5. Reproducción offline y cobertura

Rust 1.100.1 exacto, fijado en `rust-toolchain.toml`, ya instalado sin cambiar
el default global. Desde raíz del checkout principal y con la caché ya
verificada por prime (si falta algo, detenerse; sin red):

```sh
rustup run 1.100.1 rustc --version
rustup run 1.100.1 cargo --version
export CARGO_HOME="$PWD/../loxi-orchestrator-contract/target/c2-contract/cargo-home"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$PWD/target/loxi62"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
rustup run 1.100.1 cargo tree --offline --locked -i loxi-core
rustup run 1.100.1 cargo tree --offline --locked -d
rustup run 1.100.1 cargo fmt --all -- --check
rustup run 1.100.1 cargo check --offline --locked --all-targets
rustup run 1.100.1 cargo test --offline --locked --all-targets -- --test-threads=1
rustup run 1.100.1 cargo test --offline --locked --doc -- --test-threads=1
rustup run 1.100.1 cargo doc --offline --locked --no-deps
git diff --check
```

| Objetivo | Evidencia de integración |
|---|---|
| Dos dominios, AND, competencia, discovery read-only, settlement | two_domains_discovery_read_only_competition_idempotency_and_receipt |
| Selección explícita no primera, +1 ms, no fallback, bindings, auth/firma | exact_and_no_fallback_owner_auth_and_authority_mutation; two_domains...; frozen_clock_expiry_and_provider_registry_no_fallback |
| Cambio de owner tras sign/admit, hold sin dispatch | review_p1_owner_changes_after_sign_no_reservation_or_dispatch; review_p1_owner_changes_after_admit_preserves_hold_without_dispatch |
| Expiry UTC/mono, cambio registry/provider, respuesta perdida, no retry | frozen_clock_expiry_and_provider_registry_no_fallback; lost_admission_confirmation_and_dispatch_responses_never_retry |
| Existing exacto sin efecto, replay/conflict de mutación | exact_read_existing_and_mutation_replay_conflict |
| Unknown/cancel/misión y recovery | unknown_dispatch_cancel_recovery_and_mission_are_conservative |
| Owner revocado, role6/14 perdidos, fresh Some, role11 actual y fence | recovery_after_owner_revocation_lost_barrier_and_current_role11; lost_confirmation_and_never_confirmed_recover_exact_history |
| Receipt perdido tras commit, owner revocado, readback exacto sin mutación, scope denegado/ausente o historial contradictorio | lost_recovery_receipt_reads_original_without_new_authority_or_settlement |
| Data phases, no bypass, cuotas, replay, resultado separado | data_plane_scope_direction_freshness_digest_and_no_live_grid_bypass; corrupt_data_is_not_disclosed_or_replayed |
| Active tras Dd y 24 h, cap Some/None, revocación/expiry | active_data_after_start_window_and_long_runtime_optional_cap |
| LOXI62 dominios, campos, inputs, selección | generic_two_domains_fields_inputs_scope_and_exact_offer |
| LOXI62 paginación, registro y mono | catalogue_paging_duplicate_definition_and_frozen_clock |
| LOXI62 descarte explícito, scope, conservación y no efecto | explicit_discard_public_paging_scope_and_retained_handles; discard_operation_does_not_affect_prepared_offer_or_execution |
| LOXI62 capacidad simultánea 128, snapshot 1024 (unitario del paginador privado), emisión atómica | frozen_snapshot_1024_with_explicit_discard_and_atomic_page |
| LOXI62 vencimiento de handle hijo y fence de callback sin admisión | exact_child_expiry_and_callback_fence_no_admission |
| LOXI62 recuperación original, cancel independiente | lost_ack_original_session_historical_cancel_distinct |
| LOXI62 settlement histórico mínimo sin permiso Result, ausencia, recibo contradictorio y revocación | historical_settlement_status_without_result_permission |
| LOXI62 prueba de publicación y perfil retirado | historical_publication_requires_exact_durable_evidence_and_retired_profile |
| LOXI62 JSON estricto y unión | projection_strict_json_and_bounded_disjoint_union |

Tests usan Grid real y firmas Ed25519 reales con claves sintéticas.
`tests/support/mod.rs` parte de fixture sintética de Grid PR7
(9ab9cc913b3108907bd090e180c3b25e4bf49e4a712d1cfae7835d1733387a6d),
adaptada a registros multi-dominio; no copia código wire ni runtime.
Custodia y journal temporales sólo de tests; autoridades, clock, Node,
staging/mediation/stop y proveedor son sintéticos. No hay demostración de
durabilidad física de Node, aislamiento, transporte real, fuente externa
de tiempo, privacidad de producción ni ejecución real de una tarea de dominio.
Candidato para revisión y QA independientes, no aprobación del implementador.
