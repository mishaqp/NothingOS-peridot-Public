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
содержат пути к тестовым ключам. Это препятствует прямому использованию
конфигураций для защищённого релиза. Фактические флаги, ключи, подписи
и индексы отката требуют анализа собранных образов. Особенно важен
`system_dlkm`, который перечислен в `BOARD_AVB_VBMETA_SYSTEM`, хотя его
запись в fstab использует корневую `vbmeta`. Проверять нужно всю цепочку
дескрипторов. Модули ядра остаются от peridot.

Файлы BoardConfig.mk и device.mk содержат SPDX Apache-2.0, fstab.qcom
содержит условия The Linux Foundation с тремя пунктами и отдельной
оговоркой о патентах. Для сравнения использованы факты конфигурации и
отпечаток SHA-256. Исходные файлы в порт не копировались.

## Что блокирует несовместимую OTA

[Проверка](../tools/recovery_preflight.py) и [разбор хранилища](../tools/recovery_storage.py)
проверяют только полный A/B ZIP. Они отклоняют сочетание payload с
альтернативным скриптовым установщиком, каталогом `partitions` или
сырьём в виде отдельных IMG, неоднозначные пути и специальные файлы.
Проверяются текстовые и protobuf-метаданные, свойства payload и согласованность
заявленных версий. Любая попытка указать wipe, downgrade или retrofit
требует остановки. Размеры групп, их состав и параметры снимков
сравниваются с эталоном отдельно.

Проверка `--verify-control` использует тот же код, что и `--candidate`
из [инструкции для локальной OTA](ORANGEFOX_PORT.md). Для чтения
разделов и ramdisk нужны e2fsprogs, erofs-utils, lz4 и gzip. Сначала
сверяются хеши, затем исследуются файлы. Итоговый отчёт не содержит
образов, программ и копий таблиц монтирования. `flash_allowed` всегда
остаётся `false`. Для установки по-прежнему требуются доверенные ключи,
проверка целевого recovery и состояния слотов, отсутствие незавершённого
слияния, проверка фактического места и испытание на телефоне.

Форматы сверены с [update_metadata.proto](https://github.com/LineageOS/android_system_update_engine/blob/b12fb307bb2f96c06370d143e38c3630f14044e0/update_metadata.proto),
[ota_metadata.proto](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/tools/releasetools/ota_metadata.proto),
[ota_utils.py](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/tools/releasetools/ota_utils.py)
и [bootimg.h](https://github.com/LineageOS/android_system_tools_mkbootimg/blob/808ecd09666ffe0ff5800f02af693abce56eb395/include/bootimg/bootimg.h).
