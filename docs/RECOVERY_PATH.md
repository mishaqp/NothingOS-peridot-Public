# Подписанный A/B ZIP через штатный recovery peridot

Цель — одна полная OTA с проверкой ZIP, метаданных и содержимого payload,
сохранением FBE и штатным обновлением неактивного слота. Исследуем передачу
одного ZIP через recovery с поддержкой A/B. Этот вариант позволяет читать
архив через sideload без помещения его в расшифрованный каталог пользователя.
Он по-прежнему требует корректного состояния metadata, поддержки Virtual A/B,
достаточного места под COW и рабочего восстановления. Ни один recovery
не получил разрешения на установку.

## Почему нужны две проверки

[OrangeFox для peridot](KYNE_AUDIT.md) имеет дополнительные сценарии до и
после обновления. Переход на штатный recovery исключает зависимость от этих
конкретных сценариев только после сверки фактического образа. Нужна также
независимая сверка исходников проверки пакета. Внешне одинаковый интерфейс
установки не устанавливает правила проверки подписи.

В [исходниках Android 17](https://github.com/aosp-mirror-neo/platform_bootable_recovery/blob/080f671785c84ae1ac38797fe1fa7364d158fab4/install/install.cpp#L608-L622)
ошибка проверки подписанного ZIP прерывает установку. Для A/B recovery
[передаёт](https://github.com/aosp-mirror-neo/platform_bootable_recovery/blob/080f671785c84ae1ac38797fe1fa7364d158fab4/install/install.cpp#L297-L324)
путь к файлу, смещение и свойства payload в update_engine_sideload. Требуется
полный ZIP с хранимым без сжатия payload.bin, штатными метаданными и
payload_properties.txt. Совмещение с отдельным исполняемым установщиком
отклоняет [проверка структуры](../tools/recovery_storage.py).

[Проверка метаданных](https://github.com/aosp-mirror-neo/platform_system_update_engine/blob/4591637f51644f5429f9e2fe589ab22b92f61842/payload_consumer/delta_performer.cc#L397-L416)
и [проверка самого payload](https://github.com/aosp-mirror-neo/platform_system_update_engine/blob/4591637f51644f5429f9e2fe589ab22b92f61842/payload_consumer/delta_performer.cc#L1429-L1446)
являются отдельными проверками. Отсутствие доверенных сертификатов,
неподтверждённое принудительное применение правил, отсутствие сведений
об SPL и несогласованная защита от отката блокируют новый маршрут.
Даже у [AOSP есть случаи](https://github.com/aosp-mirror-neo/platform_bootable_recovery/blob/080f671785c84ae1ac38797fe1fa7364d158fab4/install/spl_check.cpp#L19-L46),
когда эта проверка не гарантирует отказа при недостатке информации.
До упаковки сохраняем собственные проверки источника, реальных уровней
исправлений, признаков wipe и downgrade, версий образов и rollback.

## Отбор исходников

В [ноябрьском манифесте crDroid](https://github.com/crdroidandroid/android/blob/823087de2860e9fb1f1cd7ce8493693ace73e7ad/snippets/crdroid.xml#L19-L94)
отдельно определены bootable/recovery и system/update_engine.
Ревизии взяты из соответствующих веток до конца 8 ноября UTC. Совпадение
даты и имени проекта не устанавливает точный набор исходников OTA.

- [Вариант recovery crDroid и LineageOS](https://github.com/LineageOS/android_bootable_recovery/blob/c1ccd0b4a17557f97ed864b96f160674609c1c54/recovery.cpp#L181-L210)
  допускает зависимость обработки ошибки от типа сборки и подтверждения
  через интерфейс. Для установки порта требуется безусловный отказ при
  недействительной подписи и откате.
- В [update_engine crDroid](https://github.com/crdroidandroid/android_system_update_engine/tree/ae2176902e6052345baaba4d123b8d7a7122e552)
  нарушены обязательные проверки подписи payload и запрета отката.
  [Снимок LineageOS](https://github.com/LineageOS/android_system_update_engine/tree/b12fb307bb2f96c06370d143e38c3630f14044e0)
  также не сохраняет обе проверки AOSP в варианте для recovery. Оба варианта
  отклоняются. Положительная проверка исходной OTA на компьютере сама по
  себе не подтверждает, что код в recovery отклонит повреждённый архив.
- В [конфигурации исходной платы](https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/BoardConfig.mk#L234-L258)
  обнаружены ссылки на тестовые ключи и флаги отключения AVB. Выбор
  библиотеки libavb и параметры генерации vbmeta проверяются раздельно.
  Смена исходников библиотеки не исправляет флаги подписанного образа.

[Контроль исходников](../tools/recovery_source.py) проверяет развёрнутый
манифест с зафиксированными ревизиями и содержимое четырёх проектов. В качестве
согласованного эталона выбрана версия android-17.0.0_r2, QPR2. Проверены
[recovery](https://github.com/aosp-mirror-neo/platform_bootable_recovery/tree/e22a98009c3411d2abb521998a75b09aeb223ba1),
[update_engine](https://github.com/aosp-mirror-neo/platform_system_update_engine/tree/84e8caedd50d942d657fcf1a94285a40d0461df6),
[fs_mgr](https://github.com/aosp-mirror-neo/platform_system_fs_fs_mgr/tree/82b935c429852ae74506089ce83c32ccaa2ad57f)
и [external/avb](https://github.com/aosp-mirror-neo/platform_external_avb/tree/d0168f0691745c7e74c1c2ac6d644feb2f23a63c).
В QPR2 исходные файлы libavb совпали с версиями после исправлений Google
для [проверки цепочки](https://github.com/aosp-mirror-neo/platform_external_avb/commit/3575ab656870378d73c6dc3044cfe5689f88c852)
и [обработки ошибки выделения памяти](https://github.com/aosp-mirror-neo/platform_external_avb/commit/5262c8ef81ae5d4606da24d004bd3170308f9dcf).
В [AOSP r1](https://github.com/aosp-mirror-neo/platform_external_avb/tree/ba2dec4b035b0a3b61c5f8f8a74d86bcd450b1ee)
отсутствуют оба исправления. В [LineageOS](https://github.com/LineageOS/android_external_avb/tree/01ecfc9c3df4fbe3e785185742f3313252e70a18)
и [ветке android17-security-release](https://github.com/aosp-mirror-neo/platform_external_avb/tree/082dd18c0797ce5cca71e045bec3dd509d1c819a)
нет первого. Эти три снимка блокируются. Проверка касается библиотек
собираемой ОС. Она не позволяет определить версию AVB внутри загрузчика POCO.
Неизвестные ревизии требуют нового анализа. Не следует понижать уровень
исправлений до даты этих эталонов ради совпадения исходников.

В рабочем каталоге Android сохранить XML из `repo manifest -r` локально.
Для анализа нужно передать корень локальных исходников и путь к XML.
Проверка читает только файлы, не исполняет скрипты проектов и не создаёт
установочного архива.

```sh
python3 -m tools.recovery_source "$ANDROID_TREE" "$LOCKED_MANIFEST"
```

Контроль SHA-256 включает относительные пути, режимы, содержимое файлов
с перечисленными в EXTENSIONS расширениями и тексты ссылок на такие файлы.
Ссылки не разыменовываются. Проверка не охватывает все ресурсы дерева,
внешние зависимости, сгенерированный код и фактические флаги компилятора.
В BoardConfig.mk проверяются прямые объявления. Нужна повторная сверка
развёрнутых параметров сборки, target-files и итоговых подписей AVB.
Ни одна из проверок не выдаёт разрешения на установку.

В облаке сверены контрольные суммы файлов 12 ревизий в четырёх проектах.
Проверка с локальным манифестом только для четырёх эталонных деревьев QPR2
охватила 249 файлов recovery, 429 файлов update_engine, 269 файлов fs_mgr
и 117 файлов AVB.
Исходные конфигурации crDroid и LineageOS отклонены по флагам и тестовым
ключам. В локальных вариантах crDroid, LineageOS и PixelOS, подготовленных
[инструментом настройки платы](../tools/strict_avb_source.py), эти замечания
устранены. Проверка отдельных деревьев не подтверждает собираемость
полного Android, развёрнутую конфигурацию или доступность доверенных ключей.

## Как исключить запись поверх исходного слота

При недостатке места для снимков штатный [update_engine в recovery](https://github.com/aosp-mirror-neo/platform_system_update_engine/blob/84e8caedd50d942d657fcf1a94285a40d0461df6/aosp/dynamic_partition_control_android.cc#L511-L560)
может перейти к прямой записи и [удалить группы исходного слота](https://github.com/aosp-mirror-neo/platform_system_update_engine/blob/84e8caedd50d942d657fcf1a94285a40d0461df6/aosp/dynamic_partition_control_android.cc#L1314-L1337).
В QPR2 [libsnapshot требует userspace snapshots](https://github.com/aosp-mirror-neo/platform_system_fs_fs_mgr/blob/82b935c429852ae74506089ce83c32ccaa2ad57f/libsnapshot/snapshot.cpp#L3547-L3559)
и [не создаёт COW на /data в recovery](https://github.com/aosp-mirror-neo/platform_system_fs_fs_mgr/blob/82b935c429852ae74506089ce83c32ccaa2ad57f/libsnapshot/snapshot.cpp#L479-L482).
В контрольной OTA crDroid флаг VABC выключен. Для будущей полной замены
трёх разделов Asteroids [расчёт по реальным образам](RECOVERY_BUDGET.md)
показал нехватку места даже в оптимистичной модели LZ4 с блоками 4 КиБ.
Поэтому сейчас этот способ установки должен завершаться отказом.

[Инструмент подготовки исходников](../tools/recovery_snapshots.py) сверяет
SHA-256 каждого из семи изменяемых файлов до создания каталога назначения.
Он оставляет оригинальные деревья без изменений. Новые условия добавляются
только в локальные копии с исходными заголовками лицензий AOSP.

```sh
python3 -m tools.recovery_snapshots "$ANDROID_TREE" "$PRIVATE_DIR/recovery-guards"
```

Для проверки в облаке изменения наложены на отдельную временную копию.
У неизменённых QPR2 update_engine и fs_mgr контроль исходников показал
две причины отказа. После применения изменений с каждой из трёх исправленных
конфигураций платы получено совпадение всех четырёх контрольных сумм деревьев.
Добавление одного перевода строки по очереди в spl_check.cpp,
dynamic_partition_control_android.cc, snapshot.cpp и avbtool.py
каждый раз привело к отказу именно для изменённого проекта.

- Подготовка в recovery требует два разных слота, новую полную OTA для
  группы peridot, VABC, реальную точку монтирования metadata и отсутствие
  ожидающего обновления. При невозможности создать снимки возвращается
  ошибка с оценкой нехватки места, если её предоставил libsnapshot.
  Переход к прямой записи исключён в этой ветке кода.
- При начале обработки предыдущего обновления и при завершении новой
  операции дополнительно проверяется состояние снимков. В recovery при
  [отмене под блокировкой](https://github.com/aosp-mirror-neo/platform_system_fs_fs_mgr/blob/82b935c429852ae74506089ce83c32ccaa2ad57f/libsnapshot/snapshot.cpp#L212-L240)
  запрещена принудительная отмена. Остатки записей, неизвестный формат
  и занятое состояние блокируют начало новой установки. Явная отмена
  незавершённой операции по-прежнему возможна, если штатная проверка
  считает её безопасной. Восстановление после прерывания требуется
  отдельно проверить до использования на устройстве.
- Sideload отклоняет отключение обязательных проверок, запросы стирания
  или снижения SPL и отсутствие штатного хранилища сертификатов. Для
  ошибки запуска передаётся объект Error и сразу возвращается ошибка,
  без ожидания события, которое после отказа может не наступить.

В [тесте с g++](../tests/test_recovery_snapshots.py) новые блоки C++17
компилируются и исполняются на имитациях API. Дополнительно в облаке
на тех же имитациях проверены полные тела изменённых методов
`PreparePartitionsForUpdate`, `FinishUpdate` и `TryCancelUpdate` из
зафиксированных исходников QPR2. Они прошли и дополнительную проверку
с C++20 и UndefinedBehaviorSanitizer. Проверены успешный путь,
нехватка COW без прямой записи, занятые снимки, ошибки metadata, неверный
слот, повреждённое состояние, неполный набор разделов и запрет отката.
Сборка Android и испытания libsnapshot на настоящем накопителе остаются
открытыми. Эти изменения не исправляют уже установленные версии OrangeFox.

## Проверка recovery.img из OTA

[Профиль recovery](../tools/recovery_profile.py) запускается после проверки
оригинального ZIP, двух диапазонов payload и цепочки AVB в том же временном
каталоге. Загрузочный образ v4 и его ramdisk читаются без монтирования и
запуска кода устройства. Имя сертификата и место хранения существенны.
Оба штатных загрузчика ищут записи с окончанием `x509.pem` в
`/system/etc/security/otacerts.zip`. Сверяются SPKI ключа OTA, читаемость
выбранных записей, тип ключа, алгоритм подписи сертификата и наличие публичного
тестового ключа. Отдельный файл устаревшего ключа payload не является
обязательным при наличии корректного хранилища. См.
[recovery](https://github.com/LineageOS/android_bootable_recovery/blob/c1ccd0b4a17557f97ed864b96f160674609c1c54/otautil/verifier.cpp#L311-L468)
и [update_engine](https://github.com/LineageOS/android_system_update_engine/blob/b12fb307bb2f96c06370d143e38c3630f14044e0/payload_consumer/certificate_parser_android.cc#L29-L121).

Для A/B проверяются путь к update_engine_sideload и признаки Boot Control.
[Штатный sideload](https://github.com/LineageOS/android_system_update_engine/blob/b12fb307bb2f96c06370d143e38c3630f14044e0/aosp/sideload_main.cc#L138-L165)
создаёт BootControlInterface через библиотеку. Наличие утилиты bootctl
отмечается отдельно. Обнаруженные строки ELF и имена программ являются
статическими признаками. Они не гарантируют реально выбранную ветвь,
успешную инициализацию HAL и загрузку правильной реализации из ramdisk.
Проверка также сопоставляет fstab трёх разделов, наличие FBE v2, wrapped
keys, шифрования metadata, checkpoint и поддержку EROFS. Наличие функций
в таблице не доказывает расшифровку данных.

## Контрольные OTA

В [первом запуске Actions 50595395132](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132)
образ recovery проверялся в составе каждой полной подписанной OTA.
[Повторный запуск 50596652879](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50596652879)
разделил причины отклонения сертификатов. Успех задачи означает, что измерения
собраны. Установка заблокирована для всех четырёх вариантов.

| Источник и задача | Тип | Сравнение ключа OTA с recovery | Строка о пропуске проверки payload |
|---|---|---|---|
| [crDroid, 08.11](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50596652879/job/156122139039) | user | один ключ, совпал | есть |
| [PixelOS, 15.11](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50596652879/job/156122139013) | userdebug | среди двух есть совпадение, хранилище отклонено | не обнаружена |
| [LineageOS, 27.11](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50596652879/job/156122139082) | userdebug | один ключ, совпал, хранилище отклонено | не обнаружена |
| [Neoteric, 06.12](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132/job/156118182603) | user | один ключ, совпал | не обнаружена |

У всех четырёх образов найдены A/B, Boot Control, sideload, adbd и ссылки
на штатное хранилище. В семи сценариях каждого recovery (шести у Neoteric)
не выявлены рассматриваемые действия OrangeFox. Во всех случаях таблица
fstab из recovery совпала с vendor и vendor_boot, в том числе по FBE v2,
wrapped keys, шифрованию metadata и checkpoint. Индекс отката recovery
составил 1793491200 для первых трёх и 1793836800 для Neoteric. В каждом
случае флаги дочернего образа равны 0, связь с цепочкой подтверждена.
Во всех корневых vbmeta флаги равны 3, поэтому ни один вариант не подходит.
У Neoteric дополнительно отклонены алгоритмы хеширования для odm, product,
system и system_ext.

У первых трёх указано `ro.ota.allow_downgrade=true` при `ro.secure=1`
и `ro.debuggable=0`. Такое свойство блокируется независимо от варианта
реализации. [AOSP QPR2](https://github.com/aosp-mirror-neo/platform_system_update_engine/blob/84e8caedd50d942d657fcf1a94285a40d0461df6/aosp/hardware_android.cc#L234-L239)
учитывает отладочный режим, у форков условия отличаются. Одна строка
в свойствах не доказывает успешность отката. Сообщение о возможности
подтверждения через интерфейс обнаружено во всех четырёх ELF. Наличие или
отсутствие такой строки не гарантирует конкретного поведения.

В PixelOS и LineageOS первая версия анализа отклонила хранилище целиком
и ошибочно сообщила об отсутствии ключа. Повторный запуск показал,
что SPKI OTA присутствует, но в каждом хранилище есть как минимум один
сертификат с устаревшим алгоритмом подписи. Это свойство сертификата.
Оно само по себе не определяет алгоритм фактической подписи ZIP.
Теперь отдельно отмечаются ошибки ZIP и PEM, неподходящие имена записей,
устаревшие и неподдерживаемые алгоритмы и несовпадение ключа с заведомо
читаемым набором. При отклонении хранилища поля `ota_key_count` и
`ota_key_in_store` равны `null`. Признак `observed_ota_spki` относится
только к успешно разобранным записям. Даже совпадение в одной из них не
устраняет блокировку при ошибке в другой записи.

В recovery не найден отдельный ELF snapuserd. Локальная сверка ramdisk
контрольной crDroid показала, что в init_boot есть ссылка snapuserd и
отдельный ELF snapuserd_ramdisk. Это соответствует [описанию QPR2](https://github.com/aosp-mirror-neo/platform_system_fs_fs_mgr/blob/82b935c429852ae74506089ce83c32ccaa2ad57f/libsnapshot/snapuserd/Android.bp#L198-L209).
Доступность этой службы в фактически загруженном recovery остаётся
неподтверждённой. Состояние snapshots, доступность места и завершение
слияния на телефоне неизвестны. Восстановление исходного слота, обработка
ошибок на повреждённой OTA и аппаратные ограничения отката требуют
отдельного испытания. Операции с устройством не выполнялись.
