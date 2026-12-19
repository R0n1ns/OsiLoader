# containerd и Kubernetes

Kubelet передаёт запрос загрузки в CRI containerd. Имя `127.0.0.1:15000/corp/team/demo@sha256:…` адресует HTTPS-прокси на том же рабочем узле. Для приватного репозитория kubelet берёт учётные данные из `imagePullSecrets`, а прокси применяет свой ACL. Псевдоним `corp` выбирает настроенный upstream. Слои хранятся в CAS узла и передаются соседям по mTLS. [Документация CRI](https://github.com/containerd/containerd/blob/main/docs/hosts.md) · [Документация Kubernetes](https://kubernetes.io/docs/concepts/containers/images/)

## Маршрутизация и доверие

В контейнерном рантайме рабочих узлов включите `config_path = "/etc/containerd/certs.d"` для registry CRI. Для конфигурации containerd формата 3 или 4 используйте секцию `plugins."io.containerd.cri.v1.images".registry`. При сохранённом формате 2 используйте `plugins."io.containerd.grpc.v1.cri".registry`. Конфигурация [kind](../configs/kubernetes/kind.yaml) содержит соответствующий патч для каждого формата. Версия формата файла и версия бинарника containerd могут различаться.

На каждом worker установите CA прокси в `/etc/containerd/certs.d/127.0.0.1:15000/ca.crt`. Сертификат прокси должен содержать IP SAN `127.0.0.1`. Рядом разместите `hosts.toml`.

```toml
server = "https://127.0.0.1:15000"
[host."https://127.0.0.1:15000"]
  capabilities = ["pull", "resolve"]
  ca = "/etc/containerd/certs.d/127.0.0.1:15000/ca.crt"
```

Этот namespace containerd задаёт единственный HTTPS-адрес. Секрет Kubernetes типа `kubernetes.io/dockerconfigjson` должен содержать запись для того же `127.0.0.1:15000`. Сервисная учётная запись upstream и локальный пользователь прокси имеют отдельные секреты. CA для клиентов, CA upstream и CA межузлового mTLS также разделены.

Стенд запускает три Deployment с одним экземпляром на каждом worker. `hostNetwork` связывает прокси и административный порт с loopback узла. Gossip и mTLS слушают внутренний IP worker, а сертификат peer удостоверяет стабильный идентификатор кеша. Для каждого Deployment Kubernetes монтирует отдельный Secret и каталог на закреплённом worker. Стратегия `Recreate` освобождает локальные порты перед запуском замены. Контейнер работает от UID 65532, без токена ServiceAccount и без Linux capabilities. Локальный том сохраняется при пересоздании Pod на том же worker.

## Приёмка на выделенном kind

Нужны Docker с Linux-контейнерами, kind v0.32.0, kubectl, Go и Python 3.11+ с `bcrypt` и `cryptography`. Используйте отдельное имя кластера и kubeconfig. Нужен локальный образ `registry:2` либо доступ к Docker Hub. Для arm64 соберите тестовый Linux-бинарник для arm64 и передайте `--arch arm64`. [Версии kind и образов](https://github.com/kubernetes-sigs/kind/releases/tag/v0.32.0)

```sh
make image
kind create cluster --name osi-stage26 --kubeconfig .work/kube-stage26 \
  --config configs/kubernetes/kind.yaml --wait 240s \
  --image kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5
kubectl --kubeconfig .work/kube-stage26 wait node --all --for=condition=Ready --timeout=240s
python3 scripts/kubernetes_lab.py --cluster osi-stage26 --kubeconfig .work/kube-stage26
kind delete cluster --name osi-stage26 --kubeconfig .work/kube-stage26
```

Сценарий создаёт временный TLS registry, развёртывает прокси и использует образ по digest. На первом worker проверяется холодный pull через `crictl`. На втором запускается Pod и сравниваются байты CAS и источников. Третий worker сначала отклоняет неверный CA и запрещённый репозиторий. Затем сценарий аварийно останавливает Docker-контейнер первого worker, ждёт изменения Ready и membership и запускает Pod на третьем worker. Объём передачи сопоставляется со счётчиком второго worker.

После запуска первого worker сценарий подтверждает принадлежность digest при доступном upstream. После аварии ранние подтверждения могут быть сброшены согласно политике офлайн-доступа. Затем проверяются SHA-256 файлов на диске после удаления Pod, новый UID после его пересоздания и выдача из прежнего CAS с выключенным upstream. В конце сценарий удаляет namespace, временный registry, свои рабочие каталоги и настройки доверия containerd. Команда `kind delete cluster` удаляет выделенные рабочие узлы.

## Результат приёмки

На Docker Desktop в выделенном кластере kind с тремя worker использовались Kubernetes v1.36.1 и containerd 2.3.1. Контрольный образ имел digest `sha256:b326be0a1d300f1a9b006c71a73b0e486239c5442de0f4d11fc43d2c1518c239`. В таблице приведён объём тел blob, включая конфигурацию образа. Запросы манифеста и HEAD в эти числа не входят.

| Действие | Из registry, байт | От соседа, байт | Проверка |
| --- | ---: | ---: | --- |
| CRI pull на первом worker | 1 416 033 | 0 | RepoDigests |
| Pod на втором worker | 0 | 1 416 033 | Succeeded, совпало с отправкой первого |
| Pod на третьем при NotReady первого | 0 | 1 416 033 | Succeeded, совпало с отправкой второго |
| Чтение после пересоздания первого кеша | 0 | 0 | 1 416 033 байта из локального тома |

Контрольные запросы с чужим CA и запретом ACL завершились ошибкой доверия и HTTP 403 соответственно. CRI не зарегистрировал ни один из отклонённых образов. После восстановления membership вернулся к трём участникам. При выключенном registry новый Pod кеша выдал все проверенные объекты. Сценарий удалил временные ресурсы и настройки доверия, затем выделенный кластер был удалён. Проверен отказ виртуального worker на одном физическом хосте. Потеря диска и перенос локального тома на другой хост в этот опыт не входили.
