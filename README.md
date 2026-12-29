# IAM Service

Servicio IAM multi-tenant independiente para Agronet y proyectos futuros. Centraliza login y autorización manteniendo cuentas aisladas por plataforma y membresías por tenant.

## Estado

El servicio implementa administración multi-plataforma, JWT, roles scoped, login con Google, verificación/reset/invitaciones por email y configuración inicial de producción. El correo se entrega exclusivamente mediante outbox cifrado y Notification; IAM no renderiza plantillas ni usa SMTP. El desarrollo local usa SQLite sin Docker; producción usa PostgreSQL y Docker Compose. También incluye el contrato de `authz_version`, invalidación durable por outbox y mutaciones firmadas e idempotentes detrás del API Gateway. El despliegue de producción se expone como workflow reutilizable y lo inicia un orquestador externo.

- [Requisitos](docs/requirements.md)
- [Fases y tareas de implementación](docs/implementation-plan.md)
- [Arquitectura técnica y modelo de datos](docs/architecture.md)
- [Contrato de API v1](docs/api-contract.md)
- [Contrato OpenAPI v1](docs/openapi.yaml)
- [Contrato de autorización con Gateway](docs/gateway-authz-contract.md)
- [Configuración de desarrollo y entornos](docs/development-setup.md)
- [Despliegue y operación](docs/deployment.md)
- [Backup y restore](ops/backup/restore-runbook.md)
- [Decisiones arquitectónicas (ADR)](docs/decisions/)
- [Diagramas PlantUML](docs/diagrams/)

La especificación OpenAPI es el contrato machine-readable de v1. Revisa el [plan de implementación](docs/implementation-plan.md) para tareas completas y bloqueos del MVP.


La configuración productiva requiere `IAM_EMAIL_OUTBOX_KEY_FILE`, `IAM_NOTIFICATION_CREDENTIAL_FILE`, `IAM_NOTIFICATION_BASE_URL` e `IAM_GATEWAY_WEBHOOK_SECRET_FILE`, además del secreto interno de eventos. Compose/Helm incluyen los workers independientes de autorización y correo. Aplicar todas las migraciones: `notifications.0004` retira las tablas de plantillas y entregas SMTP; no hay datos productivos que conservar. La consulta operativa de aceptación/estado usa `python manage.py auth_email_status --operation <uuid>` y no imprime destinatarios ni enlaces.


### Published images in deployment

The reusable deploy workflow downloads the published IAM image tagged with the
source commit SHA on the GitHub runner. It transfers the image and runtime
configuration over SSH. Compose loads the image and starts the web and worker
services without building application images on the host.

For private packages, configure `GHCR_READ_TOKEN` in the caller's selected
GitHub Environment with read access to the IAM package. Without it, the caller's
GitHub token is used and must have package read access. Keep
`IAM_REPOSITORY_TOKEN` for private source checkout when needed. Publish the
source commit successfully before deploying and pin the updated deployment
workflow and action references in callers.
