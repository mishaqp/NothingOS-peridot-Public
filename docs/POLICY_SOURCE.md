# Подготовка строгой политики peridot из исходников

[Инструмент](../tools/strict_policy_source.py) создаёт в закрытом каталоге
девять замен для исходного дерева Android. Он удаляет ровно по одному
проверенному объявлению `permissive` в каждом TE-файле. Пустая строка
остаётся на месте объявления. Остальные байты, включая правила доступа,
запреты и лицензионные уведомления, сохраняются. Ядро, HAL, исполняемые
файлы, разделы и свойства сборки не меняются.

## Выбор входов

| Исходный проект | Каталог в Android | Проверяемые домены |
| --- | --- | --- |
| [crDroid system/sepolicy](https://github.com/crdroidandroid/android_system_sepolicy/blob/7b39d96034a43483e677206a40eb39ce774cb27b/private/su.te#L141-L146) | `system/sepolicy` | `su` |
| [crDroid device sepolicy](https://github.com/crdroidandroid/android_device_crdroid_sepolicy/blob/b5b91f8e77e99a310109a630b40153eeb35083d7/common/private/backuptool.te#L9-L11) | `device/lineage/sepolicy` | `backuptool` |
| [Qualcomm QSSI](https://github.com/LineageOS/android_device_qcom_sepolicy/blob/a8385f33b31aac5ba7f001413f4d67c7c9bf632e/generic/private/qti-testscripts.te#L32-L36) | `device/qcom/sepolicy` | `qti-testscripts` |
| [Qualcomm vendor](https://github.com/LineageOS/android_device_qcom_sepolicy_vndr/blob/3d37d21988dcc27bacefc37bb469b628d5790322/SEPolicy.mk#L26-L47) | `device/qcom/sepolicy_vndr/sm8650` | `vendor_pdt_app`, `vendor-qti-testscripts`, `aoncameraservice_app`, `vendor_hal_debugutils_default`, `vendor_cta_app`, `vendor_logkit_app` |

Каталог sm8650 указан [селектором политики для платформы pineapple](POLICY_EXPERIMENT.md#tracing-permissive-declarations-to-the-build-configuration).
Обычная загрузка и recovery имеют разные наборы входов. Правило внутри
`recovery_only` оставлено без изменений. Для recovery потребуется отдельная
сборка и отдельная проверка. Файлы из исторических копий API не изменяются.

Таблица имён совпала с [выбранными CIL из OTA crDroid](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50554159442).
Совпадение не устанавливает точный манифест сборки. Читаются только
обычные файлы Git по полным идентификаторам коммитов и зафиксированному
SHA-256 каждого входа. Устаревший рабочий каталог и локальные правки
не используются. Права на исходники остаются у их авторов. В репозитории
сохраняются только инструмент, тесты, идентификаторы и результаты сверки.

## Воспроизведение

Нужны Git, Python 3.11+, GNU make и GNU m4. Работать вне каталога проекта
с закрытым каталогом для результатов. При повторном запуске на том же
кэше пропустите `--fetch` и укажите новый путь для результата.

```sh
set -eu
w=$(mktemp -d)
python3 -m tools.strict_policy_source --fetch --repos "$w/cache" --variant user --output "$w/te"
(cd "$w/te" && find . -name '*.te' -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
python3 -m unittest discover -s tests -p test_strict_policy_source.py -v
```

Для проверенных ревизий SHA-256 списка хешей на Linux равен
`0b7e827e2e61855caf174b289efc3bfa40900198a9a1bbc9404997ffbd976a47`.
Локальная сверка 20 декабря 2026 года воспроизвела все девять файлов
побайтово из двух независимых каталогов Git, включая чистую загрузку.
Все пять тестов прошли с GNU make и GNU m4.

## Результаты для обычной загрузки

Два проверенных make-файла выбирают каталоги для pineapple. Затем GNU m4
обрабатывает выбранные файлы с [макросами платформы](https://github.com/crdroidandroid/android_system_sepolicy/blob/7b39d96034a43483e677206a40eb39ce774cb27b/public/te_macros#L579-L586)
и `target_recovery=false`. После удаления ожидаемых объявлений сравниваются
все остальные байты обоих результатов препроцессора.

| Вариант | Выбрано из 9 файлов | Объявлений до | После |
| --- | ---: | ---: | ---: |
| user | 3 | 1 | 0 |
| userdebug, контроль | 9 | 9 | 0 |
| eng, контроль | 9 | 9 | 0 |

В варианте user тестовые каталоги Qualcomm исключены. Объявление `su`
в платформе остаётся активным даже в этом варианте. Одного выбора user
недостаточно. Варианты userdebug и eng используются только для контроля.
Подготовка выходного каталога разрешена лишь для user.

**Граница проверки.** Обработаны перечисленные файлы и макросы.
Сообщение `compiled=false` означает, что полная сборка Soong на этом
шаге не выполнялась. При интеграции следует сверить все ревизии в
изолированном исходном дереве, собрать штатный user-вариант с отключёнными
отладочными компонентами и включёнными проверками neverallow, затем
сверить реальные CIL и собранную политику, метки и выбор политики init.
Не переносить контрольные файлы crDroid в разделы Nothing автоматически.
Изменение только указанных TE не гарантирует отсутствия других permissive
доменов или отказов HAL в конечной сборке. Подготовленные входы не являются
установочным пакетом. Установка не разрешается.
