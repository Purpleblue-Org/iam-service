# Mutaciones y efectos de autorización

Responsable: IAM. La fuente de verdad son las transacciones Django. Gateway comprueba la versión por plataforma/sujeto; no interpreta cambios de negocio.

| Mutación | Cambio de versión/outbox | Efecto de sesión/JWT |
|---|---|---|
| Rol: permisos, estado o baja | Usuarios globales y de membresías afectadas, en la misma transacción de la vista | JWT previo queda obsoleto en Gateway; refresh calcula autoridades nuevas |
| Reemplazar roles globales | Servicio `replace_global_roles` escribe asignaciones, versión y evento en una transacción; devuelve roles y eventos | Revoca permisos anteriores en todos los contextos de ese usuario/plataforma |
| Reemplazar roles de tenant | Servicio `replace_tenant_roles` escribe asignaciones, versión y evento atómicos | Versión por usuario/plataforma; invalida también JWT de otros tenants del mismo usuario |
| Estado de tenant, usuario o membresía | Vistas de plataformas registran afectados y evento en la transacción de mutación | Admisión Gateway rechaza versiones antiguas; IAM vuelve a validar estados al renovar |
| Aceptar invitación | Reutiliza el evento del servicio de roles; alta de membresía sin cambio de roles emite su evento propio | No se duplica el incremento por la misma asignación |
| Crear rol sin asignaciones / campos descriptivos | Evento vacío para mantener ACK síncrono e idempotencia | No cambia permisos efectivos |
| Refresh, login, cambio de tenant | Emite versión vigente con lock mientras calcula autoridades | Refresh rotatorio; reuse revoca sesión y refresh posteriores |
| Logout / reset de contraseña | Revoca sesiones/refresh correspondientes; no modifica permisos globales | JWT ya emitido conserva validez hasta expiración; no se promete revocación instantánea por `authz_version` para revocación de una sola sesión |
| Rotación de credencial administrativa | Credencial nueva/revocada, sin cambio de roles de usuarios | IAM valida credencial en cada petición; no es access JWT de usuario |

No escribir asignaciones con ORM directo fuera de los servicios de aplicación. Cambios de permisos/estado de rol se mantienen en las vistas transaccionales existentes. Los tests cubren rollback de versión/outbox y servicio de roles, incrementos concurrentes, trigger PostgreSQL, versión en refresh y detección de reuse. Una DB restaurada puede reintroducir credenciales: seguir el runbook de restore antes de habilitar tráfico. La invalidación de conexiones abiertas de dominios sigue el contrato X04/X05.
