# ADR-0009: Delegar correo de autenticación a Notification

## Estado

Aprobado como arquitectura objetivo antes del primer despliegue de producción. Sustituye la decisión de transporte y propiedad de plantillas de [ADR-0007](0007-plantillas-correo-por-plataforma.md). Implementado en IAM sin transporte alternativo: outbox cifrado, relay, estado, configuración y retirada de modelos/endpoints SMTP; aceptación externa con Notification pendiente.

## Contexto

No hay datos de producción que migrar. La implementación anterior generaba tokens/URLs y además renderizaba y transportaba correo en IAM. Esa vía con `transaction.on_commit` se retiró. Acción y solicitud cifrada se persisten ahora juntas.

## Decisión

- IAM conserva emisión y validación de tokens/OTP, destinatario autorizado, allowlist de URL y respuesta pública genérica.
- Notification posee plantillas versionadas por plataforma/propósito/idioma y el transporte SMTP. IAM le entrega variables autorizadas, incluida una URL de acción sensible que IAM construye.
- IAM escribe acción y outbox cifrado en la misma transacción. Un relay llama a Notification con identidad de servicio exclusiva, `operation_id` idempotente y vencimiento no mayor que el token.
- Notification acepta solo tras persistencia durable, cifra temporalmente el payload sensible y publica a JetStream únicamente IDs. El worker no envía después del vencimiento y borra contenido sensible al terminar o expirar.
- Tokens, URLs de acción y cuerpo sensible quedan fuera de logs, métricas, analytics, DLQ e inbox. El estado de proveedor aceptado no equivale a entrega al usuario.

El [contrato IAM → Notification](../../../notification-service/docs/iam-email-contract.md) detalla responsabilidades, fallos y trabajo pendiente de implementación.

## Consecuencias

La administración de plantillas y los secretos SMTP pertenecen a Notification. IAM ya retiró endpoints, scopes y tablas EmailTemplate/EmailDelivery mediante notifications.0004. No se mantiene compatibilidad con esos endpoints porque no hay datos productivos. El despliegue exige la credencial de Notification, su origen y la clave de outbox; la aceptación del receptor/proveedor se verifica por separado.
