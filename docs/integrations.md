# Framework integrations

Framework identification uses installed project declarations, static import statements and Docker filenames. The scan avoids importing project modules or invoking a framework startup routine. Detection is heuristic, so follow the steps for frameworks inferred from dynamic dependencies.

## Django and Django REST Framework

Scan settings for debug, allowed hosts, CORS, hardcoded secrets and unencrypted requests.

```sh
devdoctor check security --path .
devdoctor check env --path .
```

Pass records from Django's query capture mechanism to `QueryDoctor().analyze_django(records)`. Restrict capture to a development or test run. For Django REST Framework APIs use the API module to probe the authenticated or unauthenticated health route.

## FastAPI and Flask

Export your OpenAPI JSON in your application environment and set `[api].openapi` to the resulting local path. Configure a GET health check and an expected JSON schema. Then run `devdoctor check api --allow-network`. Use `--credential-origin` only for exact approved HTTPS origins that should receive a configured bearer credential. Flask apps can use the same health check configuration.

## SQLAlchemy, Redis, Celery and Aiogram

Use `analyze_sqlalchemy` with independently captured statement and latency records. To inspect a Redis connection, set the database URL environment variable to the service's Redis URI and explicitly enable networking. Flask, Celery and Aiogram projects can run the environment and security checks before deployment. Keep worker and bot credentials in a secret store.

## Docker and Docker Compose

A Dockerfile or a recognized Compose filename is included in detected frameworks. Scan the checkout for potential credentials in declarative configuration and use API checks against a running container health endpoint. Configure the database hostname from the context where DevDoctor runs. Inside Compose it is usually a service name, while from the host it is typically a published port. No container management commands are issued during scanning.
