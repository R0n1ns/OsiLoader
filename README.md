# osiServ

Распределённый кеш OCI-образов на Go 1.27. Цель проекта — ускорить повторный pull на соседнем узле без повторного скачивания слоёв из registry.

- [Задание](docs/task.txt)
- [Устройство узла](docs/architecture.md) и [решения](docs/decisions/0001-design.md)
- [План](docs/development-plan.md) и [текущее состояние](docs/progress.md)
- [Проверки](docs/testing.md) и [правила разработки](AGENTS.md)

Целевой сценарий после реализации прокси — войти через `docker login localhost:5000` и скачать `docker pull localhost:5000/corp/team/app:v1`. Для Podman используется тот же адрес.
