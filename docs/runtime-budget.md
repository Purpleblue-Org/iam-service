# Dependencias, artefactos y presupuesto IAM

`constraints.txt` fija la resolución completa de runtime y herramientas de CI en Python 3.12. CI e imagen usan esos mismos pins; setuptools también queda fijado en pyproject. Para actualizar, resolver `.[dev]` en un entorno limpio, revisar todos los cambios de constraints y ejecutar la suite PostgreSQL, OpenAPI e imagen. Son pins de versiones, no un lock multiarquitectura con hashes de cada wheel. La imagen base todavía debe promoverse por digest en el entorno operativo.

El Dockerfile ejecuta como UID/GID 10001 y admite `VCS_REF`, almacenado en `org.opencontainers.image.revision`. Registrar digest de imagen, commit, migraciones y manifiesto con cada release. El CI construye el artefacto y comprueba sus system checks. No introducir compiladores ni herramientas de desarrollo en la imagen runtime.

| Dependencia | Criticidad / timeout | Concurrencia y recuperación |
|---|---|---|
| PostgreSQL | Fuente de verdad; connect timeout 5 s, CONN_MAX_AGE configurable (default 60 s) | Gunicorn default 3 procesos síncronos por réplica; sumar workers y jobs, no solo web. Triggers/locks se prueban en PostgreSQL |
| Gateway webhook | Entrega durable de revocación; timeout por conexión configurado (default 5 s), sin redirects | Un envío a la vez por proceso worker; lease 120 s renovado por entrega, backoff hasta 1 h y reclaim tras muerte |
| Notification | Asíncrona, fuera del commit HTTP; timeout 5 s y sin redirects | Relay independiente, operación estable, lease 120 s, backoff hasta 1 h, TTL ≤ token/24 h |

Presupuestar conexiones DB como `réplicas_web × procesos × threads + procesos_authz + procesos_correo + migraciones/jobs + margen_operativo`. Con web default de 3 procesos, dos réplicas web y un proceso de cada relay, la base es 8 conexiones persistentes potenciales antes de jobs/margen. No aumentar `workers` o `threads` sin ajustar PostgreSQL/proxy de conexiones y medir la carga. El valor real depende también del servidor de aplicación y su pool; este cálculo no reserva capacidad automáticamente.

`dispatch_authz_outbox --loop` y `dispatch_auth_email_outbox --loop` manejan SIGINT/SIGTERM: dejan terminar el envío iniciado y liberan claims aún no iniciados. `check_worker --worker authz` y `check_worker --worker auth-email` comprueban heartbeat por proceso (180 s por defecto), separado de HTTP web. Ambos workers tienen healthcheck propio en Compose producción y liveness en Helm; `/tmp` debe ser escribible y por contenedor. Un heartbeat sano no significa backlog vacío ni destinos disponibles: vigilar también pendientes sin destino, edad/attempts de entregas y errores de ACK. El relay de correo es obligatorio: no existe transporte alternativo en IAM.

En producción: filesystem de solo lectura con `/tmp` temporal, sin capabilities ni escalada, secretos montados como archivos, stop grace mayor que el timeout de la dependencia en curso, readiness separada de liveness y despliegue de migraciones antes de web/workers. Helm ya define estas restricciones. La medición de capacidad, alertas y drill de shutdown con proveedores reales sigue siendo operación C.
