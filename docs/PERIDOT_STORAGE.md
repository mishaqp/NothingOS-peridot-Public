# Разделы, шифрование и схема обновления peridot

## Проверка на исходном POCO F6

[Запуск 50550221526](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550221526)
проверил [зафиксированный полный OTA crDroid 13.1](SOURCES.md) от 8 ноября 2026 года.
Проверка восстановила и сверила все 33 защищённых раздела. В `vendor`,
ramdisk `vendor_boot` и ramdisk `recovery` нашлось по одной таблице
монтирования. Все три побайтово совпадают друг с другом и с публичным
`fstab.qcom` crDroid. Recovery в этой проверке взят из самого crDroid.
Для OrangeFox необходима отдельная проверка конкретной версии.

| Что проверено | Результат | Ограничение для порта |
| --- | --- | --- |
| Семь логических разделов | Для каждого предусмотрены EROFS и ext4, чтение без записи, выбор слота и первое монтирование через fs_mgr | Сохранять таблицу peridot, включая AVB и оба DLKM |
| `/data` | F2FS, inlinecrypt, FBE v2, wrappedkey_v0, шифрование метаданных, checkpoint на уровне ФС | Нужны совместимые vold, KeyMint и ядро. Расшифровка данных телефона не проверялась |
| `/metadata` | F2FS и раннее монтирование. Каталог ключей расположен под `/metadata/vold` | Нельзя подменять разметку и очищать раздел |
| Virtual A/B | `snapshot_enabled=true`, `vabc_enabled=false`, версия COW не задана | Не переносить настройки сжатия VABC из другого проекта |
| Место для снимков | В манифесте нет ни одной ненулевой оценки COW | Свободное место нужно определять с учётом активных экстентов и состояния устройства |
| OTA | Метаданные A/B подтверждают SPL 2026-11-01 и время сборки 1794105603. В полной OTA нет флагов wipe и downgrade | У донора SPL 2026-09-01. Откат и изменение заявленной даты исключены |
| Postinstall | В payload для `system` и `vendor` указаны ext4 и необязательная обработка | Перенос старых настроек на EROFS приводит к несовпадению типа ФС |

[Повторная проверка 50550717307](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550717307)
восстановила также `system`, `product` и `system_ext`. Все семь логических
разделов crDroid фактически используют ext4. SDK, уровень исправлений и
время сборки в свойствах `system` совпадают с метаданными OTA. Оба
заявленных postinstall-файла найдены в образах. Их код не запускался.

При подстановке трёх EROFS-разделов Nothing OS обнаружено одно
несовпадение в конфигурации postinstall. План crDroid предполагает
монтирование `system` как ext4 для `system/bin/otapreopt_script`.
У `vendor` остаётся исходная ext4 с `bin/checkpoint_gc`.
Теперь проверка частного кандидата отклоняет несовпадающий тип ФС и
отсутствие заявленной программы, даже если postinstall помечен как
необязательный. Тип для итогового `system` должен определяться по его
готовому образу на этапе подготовки target-files.
[Запуск 50551293289](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50551293289)
проверил [генератор параметров](../tools/postinstall.py) с реальным
`system` донора и `vendor` peridot. Обе программы найдены. Получены
EROFS для `system` и ext4 для `vendor` с сохранением обоих флагов
optional. Достаточность пространства и исправность выполнения
postinstall остаются открытыми.

Проверка ранней загрузки использует заголовки Android v4, таблицу фрагментов
vendor ramdisk и записи CPIO. Она читает файлы в памяти, не запускает
программы из прошивки и не монтирует её разделы. Настройки шифрования в
fstab сами по себе не подтверждают доступ к ключам в recovery. Работа
файлового checkpoint и слияние снимков Virtual A/B проверяются отдельно.

## Сравнение открытых деревьев

| Дерево и ревизия | Разметка и AVB | Монтирование | Virtual A/B и postinstall |
| --- | --- | --- | --- |
| crDroid 17.0, `a13313e` | [BoardConfig](https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/a13313ec0a25300932859790680292f007f19e38/BoardConfig.mk#L183-L268) | [fstab](https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/a13313ec0a25300932859790680292f007f19e38/rootdir/etc/fstab.qcom#L38-L59) | [device.mk](https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/a13313ec0a25300932859790680292f007f19e38/device.mk#L13-L41) |
| LineageOS 24.0, `d06df55` | [BoardConfig](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/BoardConfig.mk#L173-L258) | [fstab](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/rootdir/etc/fstab.qcom#L38-L59) | [device.mk](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/device.mk#L13-L41) |
| PixelOS seventeen-qpr2, `82275f0` | [BoardConfig](https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/BoardConfig.mk#L173-L258) | [fstab](https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/rootdir/etc/fstab.qcom#L38-L59) | [device.mk](https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/device.mk#L13-L41) |
| Evolution X bka, `c0cd11e` | [BoardConfig](https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/BoardConfig.mk#L183-L268) | [fstab](https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/init/fstab.qcom#L38-L59) | [device.mk](https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/device.mk#L23-L50) |

Во всех четырёх проектах `super` занимает 9 126 805 504 байта, для
`qti_dynamic_partitions` задано 9 122 611 200 байт. Разница в 4 МиБ
уже вычтена из лимита группы. В неё входят `odm`, `product`, `system`,
`system_dlkm`, `system_ext`, `vendor` и `vendor_dlkm`. На этапе 7 после
подстановки размеров трёх неизменённых образов донора в группе оставалось
1 974 026 240 байт. Фактический размер адаптированных образов, размещение
COW и свободное место в `/data` в этот расчёт не входят.

Таблицы crDroid, LineageOS и PixelOS побайтово одинаковы. У Evolution X
отличается только дополнительный флаг `fscompress` для `/data`. В
`device.mk` Evolution X включены параметры сжатия снимков LZ4, а тип
ФС postinstall для `system` связан с настройкой сборки раздела. Для нашего
проекта стоит сохранить эту связь при генерации target-files. Копирование
таблицы или свойств сжатия на peridot с текущей базой не требуется.

Все четыре BoardConfig задают параметры AVB с отключением проверок и
содержат пути к тестовым ключам. [Анализ реальных образов crDroid](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550717397)
подтвердил у корневой `vbmeta` значение флагов 3. Оба бита
[означают отключение проверки дерева хешей и верификации](https://github.com/LineageOS/android_external_avb/blob/01ecfc9c3df4fbe3e785185742f3313252e70a18/libavb/avb_vbmeta_image.h#L40-L65).
**Этот вариант цепочки непригоден для защищённой сборки.**
Проверка подписей всего ZIP, обоих подписанных диапазонов payload и
цепочки через avbtool прошла с ключами из самой поставки. Доверие
устройства к этим ключам не установлено. Пути к тестовым ключам в
исходниках сами по себе не доказывают, как подписаны реальные образы.

Дескриптор `system_dlkm` находится в `vbmeta_system`, а корневая `vbmeta`
содержит переход к нему через эту дочернюю структуру. Запись fstab,
указывающая на корневую `vbmeta`, согласуется с такой цепочкой.
Подробности сверки ключей и [позиций индексов отката](ORANGEFOX_PORT.md)
относятся к контрольному crDroid. Счётчики на конкретном телефоне неизвестны.
Модули ядра остаются от peridot.

Файлы BoardConfig.mk и device.mk содержат SPDX Apache-2.0, fstab.qcom
содержит условия The Linux Foundation с тремя пунктами и отдельной
оговоркой о патентах. Для сравнения использованы факты конфигурации и
отпечаток SHA-256. Исходные файлы в порт не копировались.

## Независимый контроль Neoteric OS

У Yuki обнаружены два различных имени выпуска от 6 декабря. Ссылка
в [peridot.json](https://github.com/Inventor365/evolution-peridot/blob/5887edb1d70364d94c3e92872b27b48d5696d03d/peridot.json)
на `082438` вернула HTTP 404. [Первая попытка](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550952334)
остановилась на загрузке, до проверки образов.

| Источник | Имя файла | Байты | SHA-256 |
| --- | --- | ---: | --- |
| JSON канала | `Neoteric-OS_peridot-5.0-20261206_082438.zip` | 3 966 479 781 | `4ea52571b9ee7bfa5374b86e40ce839bff4627e6bd43f6f829093aa4f8580236` |
| [Каталог SourceForge](https://sourceforge.net/projects/yukiverse/files/neoteric/peridot/) | `Neoteric-OS_peridot-5.0-20261206_120951.zip` | 3 965 528 226 | `2166c75da5b1d970b278cdfb2c1b043ce78ccc62f5291bb0871dc8c3d79ea444` |

У второй записи [RSS](https://sourceforge.net/projects/yukiverse/rss?path=/neoteric/peridot)
указывает ID 69818990 и время публикации 12:14:06 UTC. Для неё
[отдельная проверка](../tools/neoteric_audit.py) требует точного размера
и SHA-256 по каталогу. Метка времени в OTA сверяется с payload, свойствами
системы и датой публикации. Метка 1796545338 из JSON относится только
к `082438`. Связь какого-либо из этих архивов с прошивкой конкретного
телефона не установлена. Базой порта остаётся crDroid.

[Запуск 50551447064](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50551447064)
проверил точный архив `120951` по размеру и SHA-256, подписи ZIP и
обоих диапазонов payload, дескрипторы и подписи AVB. Обнаружены
следующие различия с исходным crDroid.

| Наблюдение | crDroid 13.1 | Neoteric 5.0 `120951` |
| --- | --- | --- |
| SDK и SPL | 37, 2026-11-01 | 37, 2026-11-05 |
| Метка времени основной сборки | 1794105603 | 1796558933 |
| Версия ядра из boot | `6.1.174-g0edbd843260b` | `6.1.182-Andromeda-v7` |
| Число разделов в OTA | 38 | 14 |
| Логические ФС и postinstall | Семь ext4, обе программы на ext4 | Семь ext4, обе программы на ext4 |
| FBE и монтирование | FBE v2, шифрование метаданных, F2FS, `checkpoint=fs` | Все три fstab побайтово совпадают с таблицей crDroid |
| Снимки | Включены, VABC выключено, нет оценок COW | Те же настройки |
| Первая версия API, дополнительные SKU VINTF | 34, не обнаружены | 34, не обнаружены. Найдены 79 XML vendor и 10 XML ODM |
| SHA-256 открытого ключа OTA в формате SPKI | `9d937edbed8c00409fa32186cd701aec99e3e3a08a924dfd34a42a4f528c0da2` | `abba23e2d9c3ef7a84132c3986e2f6ee20de77230acd30f15b839d707b23982b` |
| Флаги корневой vbmeta | 3 | 3 |
| Индексы отката recovery, vbmeta_system, boot | 1793491200 | 1793836800 |

У Neoteric в группе остаётся 703 569 920 байт до учёта снимков. Встроенная
конфигурация ядра подтверждает наличие EROFS, ext4, F2FS, шифрования
файлов, dm-verity и SELinux. Включение поддержки в ядре само по себе
не устанавливает режим при загрузке.
[Повторный запуск 50552624843](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50552624843)
подтвердил точную метку времени выпуска `120951` и показал SHA-1
в четырёх дескрипторах деревьев хешей для `odm`, `product`, `system`
и `system_ext`. Эти алгоритмы не прошли локальный критерий SHA-256
или SHA-512. Для самих подписей vbmeta применён SHA256_RSA2048.
Флаги отключения AVB тоже неприемлемы.
Подписи согласованы внутри данного выпуска, доверие к ним на телефоне
и в OrangeFox не установлено.

**Переход с Neoteric нельзя считать проверенным.** Уровень исправлений
и индексы отката нового образца выше значений crDroid. Обе системы новее
раннего донора marble с SPL 2026-09-01. Отличаются ключи OTA, ядра, состав payload и
потенциально сохранённая на устройстве версия firmware. Сходство fstab
не гарантирует расшифровку пользовательских данных или сохранение
профилей приложений. Размеры разделов и состояние слияния снимков на
конкретном телефоне остаются неизвестными.

Обе проверки рассчитаны на уже имеющийся у владельца локальный файл.
Работайте в закрытом каталоге вне репозитория, где рядом с ZIP можно
временно разместить распакованный payload и восстановленные разделы.
Нужны OpenSSL, закреплённый в [workflow](../.github/workflows/neoteric-audit.yml)
avbtool для Android 17, e2fsprogs, erofs-utils и lz4.

```sh
python3 -m tools.neoteric_audit --release 120951 "$PRIVATE_DIR/Neoteric-OS_peridot-5.0-20261206_120951.zip"
python3 -m tools.neoteric_audit --release 082438 "$PRIVATE_DIR/Neoteric-OS_peridot-5.0-20261206_082438.zip"
```

Выбирайте команду для конкретного архива. По умолчанию выбран `120951`.
У каждого профиля проверяются точный размер, SHA-256 и своя метка
времени. Для `082438` она равна 1796545338 по JSON, для `120951`
зафиксировано 1796558933 по проверенной OTA. При несовпадении проверка останавливается без попытки
выбрать другой выпуск. Скрипт не скачивает ROM и не публикует файлы.

### Проверка отката перед миграцией

[Профили миграции](../tools/migration.py) закреплены по четырём образам
каждой из двух проверенных OTA. Повторное чтение AVB на хосте показало
одинаковые нулевые индексы корня. Значения дочерних разделов различаются.

| Критерий | crDroid 08.11 | Neoteric 120951 |
| --- | ---: | ---: |
| boot, recovery, vbmeta_system, каждый отдельно | 1793491200 | 1793836800 |
| Уровень исправлений | 2026-11-01 | 2026-11-05 |
| Время payload, секунды Unix | 1794105603 | 1796558933 |

Команда `python3 -m tools.migration "$CRDROID_IMAGES" "$NEOTERIC_IMAGES"`
проверяет хеши этих входов. В направлении от Neoteric к crDroid нарушены
все пять порогов. Это сравнение двух архивов. Оно не читает счётчики
из защищённого хранилища устройства и не определяет установленную версию.

При проверке будущей локальной OTA с `--candidate` и `--candidate-sha256`
параметр `--migration-from neoteric-120951` проверяет более строгий профиль
после проверки подписей. По умолчанию действует `crdroid-20261108`.
Профиля для `082438` пока нет. Изменение метаданных или индексов вручную
недопустимо. Нужна соответствующая версия самих подписанных компонентов.

## Идентификаторы сборки

Обе [ревизии канала Yuki](https://github.com/Inventor365/evolution-peridot/commits/neoteric/)
от 6 декабря указывают на `082438`. Последняя из них появилась в 11:10 UTC.
[Запись о выпуске на SourceForge](https://sourceforge.net/p/yukiverse/activity/#6b1556b3b40a5426bd41a671)
и RSS относятся к `120951`, опубликованному позже в тот же день.
Эта последовательность не доказывает замену архива или установку любого из них.

При повторной сверке SHA-256 исходных system.img с проверенными
манифестами crDroid и Neoteric `120951` подтверждены разные образы.
У обоих значение post-build совпало с ro.build.fingerprint. В обоих
случаях эта строка описывает Android 16 и один и тот же идентификатор
`BP2A.250605.031.A3`. В /system/build.prop обеих систем указаны Android 17,
SDK 37 и другие значения ro.build.id. Кроме того, версия incremental
внутри fingerprint расходится с ro.build.version.incremental.

| Значение из system.img | crDroid | Neoteric 120951 |
| --- | --- | --- |
| ro.build.id | CP2A.260605.016 | CQ2A.261029.001-CP2A.260605.016 |
| ro.build.date.utc | 1794105603 | 1796558933 |

У Neoteric отдельное свойство ro.neoteric.date.utc равно 1796558935.
Оно отличается от времени payload на две секунды. Время из имени ZIP
и эти свойства имеют разное назначение. Подставлять одно вместо другого
при проверке отката нельзя.

При `--verify-control` результаты сопоставления записываются в
`release_identity`. Режим `--candidate` отклоняет такое расхождение
даже при совпадении подписанных метаданных с самой строкой fingerprint.
Для целевого профиля проверяются один peridot, Android 17, SDK 37,
тип user, идентификатор и версия сборки, время и уровень исправлений.
Заново разобранная OTA должна также содержать согласованное поле
post-build-incremental. В сохранённых отчётах двух ранних прогонов этого
поля нет, поэтому отдельно оно проверено на тестовом наборе. Идентификатор
не заменяет проверку SHA-256, подписей и аппаратной цепочки доверия.

## Что блокирует несовместимую OTA

[Проверка](../tools/recovery_preflight.py) и [разбор хранилища](../tools/recovery_storage.py)
проверяют только полный A/B ZIP. Они отклоняют сочетание payload с
альтернативным скриптовым установщиком, каталогом `partitions` или
отдельными образами IMG, неоднозначные пути и специальные файлы.
Проверяются текстовые и protobuf-метаданные, свойства payload и согласованность
заявленных версий. Любая попытка указать wipe, downgrade или retrofit
требует остановки. Размеры групп, их состав и параметры снимков
сравниваются с эталоном отдельно.

Проверка `--verify-control` использует тот же код, что и `--candidate`
из [инструкции для локальной OTA](ORANGEFOX_PORT.md) для проверки
содержимого разделов. Для кандидата дополнительно применяются
[требования к подписям и AVB](../tools/candidate_trust.py) с OpenSSL и
avbtool. Для чтения разделов и ramdisk нужны e2fsprogs, erofs-utils, lz4 и gzip. Сначала
сверяются хеши, затем исследуются файлы. Итоговый отчёт не содержит
образов, программ и копий таблиц монтирования. `flash_allowed` всегда
остаётся `false`. Для установки по-прежнему требуются доверенные ключи,
проверка целевого recovery и состояния слотов, отсутствие незавершённого
слияния, проверка фактического места и испытание на телефоне.

Форматы сверены с [update_metadata.proto](https://github.com/LineageOS/android_system_update_engine/blob/b12fb307bb2f96c06370d143e38c3630f14044e0/update_metadata.proto),
[ota_metadata.proto](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/tools/releasetools/ota_metadata.proto),
[ota_utils.py](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/tools/releasetools/ota_utils.py)
и [bootimg.h](https://github.com/LineageOS/android_system_tools_mkbootimg/blob/808ecd09666ffe0ff5800f02af693abce56eb395/include/bootimg/bootimg.h).
