# Загрузка Android, SystemUI и аппаратные службы

В [первом сравнении](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550918195)
и [проверке init](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50551964477)
измерены различия на [закреплённых архивах](SOURCES.md).
Контроль включает `system`, `system_ext`, `product`, `vendor` и `odm` crDroid.
Во втором наборе первые три раздела берутся от Nothing, последние два
остаются от peridot. Сопоставляются описи. Разделы не объединяются.
Проверки не охватывают установленные обновления на /data, APK внутри
APEX и динамически выбранные конфигурации устройства.

## init и ранняя загрузка

[Анализатор init](../tools/init_audit.py) прочитал 216 rc-файлов. В наборе
с Nothing видны 219 имён аппаратных служб, 30 интерфейсов и 129 служб
с явным запуском, запуском класса или интерфейса. Для 108 аппаратных
служб обнаружены исполняемые файлы по всем распознанным путям. Новых
потерь аппаратных программ, известных способов запуска и критических
служб относительно контроля не найдено. Отдельно остались 38 ссылок,
которые анализатор не смог разобрать.

[Повторный анализ](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50553380301)
показал пять новых ссылок без найденной программы. Это `dpmd`,
`mediaserver32`, `qxrsplitauxservice`, `sigma_miracasthalservice` и `tcmd`.
Из шести повторяющихся имён изменились определения `media` и `zygote`.
Объявления `media` разделены между `mediaserver.64bit_false.rc` и
`mediaserver.64bit_true.rc`, которые выбирают разные программы.
У Zygote есть варианты 32, 64 и 64_32. В vendor peridot свойство
`ro.zygote=zygote64` соответствует `init.zygote64.rc` с `app_process64`.
Это не доказывает одновременную загрузку двух определений. Нужно
восстановить порядок фактических import из ramdisk, значения свойств,
выбранный вариант Zygote, доступность APEX и разрешение символьных ссылок.
Значение `ro.mediaserver.64bit` в описи build.prop пяти разделов не найдено.
Выбор между программами медиаслужбы при загрузке остаётся открытым.
Удалять повторяющиеся службы или добавлять исполняемые файлы по этим
счётчикам нельзя. Разбор не имитирует порядок выполнения действий init.

## Ресурсы, приложения и беспроводная связь

- Из 202 отслеживаемых путей 15 не найдены в тех же местах. Среди них
  `CarrierConfigOverlayPeridot.apk`, `TelephonyOverlayPeridot.apk`,
  `xiaomi-telephony-stub.jar`, `QtiTelephonyService.apk`,
  `QtiTelephonyCompat.apk` и `libimscamera_jni.so`. В число 15 входят
  также производные файлы ART и метаданные. Нужна проверка класса,
  JNI и назначения компонента независимо от пути.
- У обоих наборов сохранены объявления защищённых трансляций
  `org.codeaurora.intent.action.RADIO_POWER_STATE` и
  `org.codeaurora.intent.action.ESSENTIAL_RECORDS_LOADED`. Это исключает
  восстановление QtiTelephonyCompat только по признаку отсутствующего APK.
  Пакет `vendor.qti.imsrcs` отсутствует в обеих описях. Проверить регистрацию
  IMS, телефонные службы, операторские ресурсы и маршрутизацию аудио
  всё ещё необходимо.
- В исследованных объявлениях нет новых разрывов обязательных
  `uses-library`. У двух настроенных Java-библиотек появились ссылки
  без соответствующего файла. Разрешение имени и наличие JAR проверяются
  отдельно. Автоматического переноса классов, библиотек и VDEX нет.
- Для сохранённых `FrameworkOverlayPeridot.apk` и `SystemUIOverlayPeridot.apk`
  нашлись все 86 и 8 выбранных имён ресурсов соответственно. Сравнение
  исключает xml и drawable. Ещё нужны проверка правил overlayable и idmap,
  приоритетов RRO, выбранных значений для SKU, геометрии UDFPS,
  профиля дисплея, яркости и частоты. Эти результаты не покрывают
  отсутствующие оверлеи из product.

В [сравнении на образах](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50552624877)
ссылка из odm peridot на `/system/framework/com.android.nfc_extras.jar`
осталась без файла. В исходном system crDroid этот JAR содержит DEX.
До восстановления нужен совместимый с Android 17 поставщик из проверяемых
исходников и проверка клиентов NFC. В product Nothing объявлена
`com.qualcomm.qti.lpa.uimlpalibrary` с адресом `/product/framework/uimlpalibrary.jar`.
У контроля нет соответствующего объявления по тому же пути. Применимость
этого компонента к конкретной SIM и SKU неизвестна.

[Проверка всех объявлений на одном разделе](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50554012410)
выявила ещё два неоднозначных имени в system_ext Nothing. Для
`com.qti.location.sdk` и `com.qualcomm.qmapbridge` указаны разные пути
для одного и того же имени библиотеки. Раньше в анализе сохранялась
последняя запись. Теперь такие имена выделяются отдельно от однозначной
ссылки на отсутствующий JAR. Необходимо проверить условия подключения
по SDK, порядок чтения SystemConfig, наличие поставщиков и клиентов GNSS.
Само расхождение не доказывает отказ геолокации.

## Подписи APK и разрешения

| Объём статической проверки в запуске 50552624877 | crDroid | С Nothing |
| --- | ---: | ---: |
| Прочитано манифестов APK | 318 | 336 |
| Архивы APK и JAR с DEX | 198 | 370 |
| Проверены подписи выбранных APK для SDK 37 | 44 | 52 |
| Ошибки проверки или разбора выбранных подписей | 0 | 0 |

У 29 из 32 общих проверенных имён пакетов различаются наборы текущих
сертификатов, у трёх совпадают. Среди изменившихся есть `android`,
`com.android.systemui`, `com.android.phone` и `com.android.settings`.
Эти четыре пакета подписаны согласованно внутри каждой сборки.
У `vendor.qti.iwlan` сохраняется ключ peridot, который совпадает с ключом
платформы только на исходной базе. Нужна проверка доступа к защищённым
интерфейсам и разрешениям при смене платформы.

В выбранных группах с общим UID новых конфликтов текущих сертификатов
не обнаружено. При переходе между выпусками имеют значение история ротации
ключей, делегированные права, записи PackageManager и приложения на /data.
Для системных участников общего UID несовместимость подписей может привести
к [ошибке загрузки](https://github.com/LineageOS/android_frameworks_base/blob/94b4c163b7dfe5ce3607f7bb8456f9573f7de57d/services/core/java/com/android/server/pm/ReconcilePackageUtils.java#L253-L288).
Разница текущих ключей сама по себе этого не устанавливает. Доверие
издателю и перенос данных не проверены. Устранение конфликта не должно
требовать отключения проверки подписи.

Ранние прогоны дали пустые наборы сертификатов из-за формата вывода
apksigner. Теперь считываются заголовки SDK 36 и 37, учитывается диапазон
SDK подписанта. [Интеграционный тест](../tests/apk_signer_integration.py)
проверяет отклонение неподписанного APK и сопоставляет SHA-256 сертификата
после подписи пустого тестового приложения с экспортом keytool.

[Сверка привилегированных разрешений](../tools/privapp_audit.py) сопоставляет
запросы APK в priv-app с определениями пакета android и XML верхнего уровня
в etc/permissions и etc/sysconfig. Для vendor и odm используется
[общая область](https://github.com/LineageOS/android_frameworks_base/blob/94b4c163b7dfe5ce3607f7bb8456f9573f7de57d/services/core/java/com/android/server/SystemConfig.java#L1645-L1677).
Явный отказ учитывается отдельно. Правила SKU, границы maxSdkVersion,
права общих UID, vendorPrivileged, обновления, APEX и другие источники
разрешений требуют проверки в [политике Android 17](https://github.com/LineageOS/android_frameworks_base/blob/94b4c163b7dfe5ce3607f7bb8456f9573f7de57d/services/permission/java/com/android/server/permission/access/permission/AppIdPermissionPolicy.kt#L1570-L1647).
Не добавляем разрешения по результату этой сверки.

Запуск 50553380301 охватил 82 привилегированных APK у контроля и 128
в наборе с Nothing. У контроля прочитано 399 определений привилегированных
разрешений, у донора 398. У запроса `android.permission.SCHEDULE_EXACT_ALARM`
пакетом `com.google.android.odad` отсутствовала запись в просмотренном
XML product. В [Android 17](https://github.com/LineageOS/android_frameworks_base/blob/94b4c163b7dfe5ce3607f7bb8456f9573f7de57d/core/res/AndroidManifest.xml#L6885-L6907)
это разрешение имеет флаги signature, privileged и appop. Первое сравнение
учитывало все запросы, включая неактивные на SDK 37. В соответствии
с [парсером платформы](https://github.com/LineageOS/android_frameworks_base/blob/94b4c163b7dfe5ce3607f7bb8456f9573f7de57d/core/java/com/android/internal/pm/pkg/parsing/ParsingPackageUtils.java#L1453-L1474)
введена фильтрация по числовым minSdkVersion и maxSdkVersion конкретного
запроса. Нечитаемые границы сохраняют запрос в проверке. Условия
requiredFeature и requiredNotFeature по-прежнему нуждаются в проверке.

В [повторном прогоне 50554012410](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50554012410)
у этого запроса подтверждено `maxSdkVersion=32`. На SDK 37 он исключается.
В описи контроля нашлись 685 записей для запрошенных разрешений, в описи с
Nothing — 1 070 разрешений и один явный отказ. Нераспознанных границ SDK
и новых запросов без решения в прочитанных XML не обнаружено. Эта проверка
устраняет ложное предупреждение без изменений списка разрешений Android.

## Зависимости от оборудования Nothing

В DEX SystemUI встречаются строки EssentialKey, GlyphLight, GlyphManager
и `vendor.noth.hardware.charge`. В `services.jar` есть EssentialKey и
`vendor.noth.hardware.face`. В `nt-services.jar` найдены упоминания зарядки,
расширений датчиков и термоконтроля. В `nt-service-wifi.jar` встречаются
hostapd и supplicant Nothing, в `NtWifiExtService.apk` также есть supplicant.
Строка Goodix найдена в CIT и FactoryTest. По этим данным нельзя выбирать
поставщика отпечатка или считать специфичную для Nothing службу обязательной.

[Разбор таблиц DEX](../tools/dex_references.py) отличает простое совпадение
строки от ссылки на метод класса, не определённого в данном DEX. Класс
может быть реализован в соседнем DEX того же APK. Вызов, его достижимость
при старте и поведение без HAL требуют отдельной проверки. Контейнеры
DEX 041 с общими таблицами пропускаются. Для каждого клиента важны
проверка доступности службы, ограничение времени ожидания, обработка
ошибок Binder и отсутствие исключения в основном потоке. Нельзя объявлять
фиктивные HAL, подменять биометрию или отключать термозащиту peridot.

В запуске 50552624877 пропущены три таблицы DEX. В разобранных таблицах
есть следующие ссылки на внешние для конкретного DEX классы.

| Архив | Семейства имён владельцев методов |
| --- | --- |
| SystemUI.apk | EssentialKey, GlyphMatrix, GlyphService, vendor.noth.hardware.charge |
| services.jar | EssentialKey, vendor.noth.hardware.face, vendor.noth.hardware.stability |
| nt-services.jar | EssentialKey, vendor.noth.hardware.charge |
| CIT.apk, NothingCardLab.apk, LogKit.apk | У CIT обнаружены EssentialKey и GlyphMatrix, у NothingCardLab — GlyphMatrix, у LogKit — vendor.noth.hardware.charge |

## Настройки для проверки в исходниках

[Генератор](../tools/device_config.py) сверяет идентификаторы peridot
и marble_global и проверяет исходные значения в описях. В закрытой
папке он готовит отдельные записи для замены при сборке каждого раздела.

- У peridot в system и vendor задан `ro.media.xml_variant.profiles=_cliffs_v0`,
  значение совпадает с `vendor.media.target_variant`. У донора в system
  оно отсутствует. Генератор восстанавливает явный выбор профиля.
- В product peridot явно выключены девять профилей Bluetooth. В product
  донора нет восьми из этих значений, для HID device указано true.
  Генератор сохраняет исходный выбор peridot для BAP, CCP, CSIP, HAP,
  HID device, MCP и VCP. Нужны проверка итогового приоритета свойств
  и аппаратные тесты соединения, аудио и звонков.
- В product сохраняется явное `ro.control_privapp_permissions=enforce`.
  Отсутствие этой строки в product донора не устанавливает фактический
  режим Android. Несогласованность привилегированных разрешений с XML
  своего раздела может прервать загрузку. Требуется сверка allowlist.

Файлы `system.prop` и `product.prop` содержат только перечисленные
параметры. Нельзя заменять ими build.prop целиком или дописывать
повторные определения. Скрипт не меняет идентичность устройства, SPL,
ключи или свойства аттестации. Фактический выбор SKU и веток кода по
`ro.product.mod_device` остаётся непроверенным.

## Локальная воспроизводимость

Сначала сверить размер и SHA-256 обоих ZIP по [workflow](../.github/workflows/framework-audit.yml).
Нужны Android SDK Build Tools с aapt, aapt2 и apksigner, Java, e2fsprogs
и erofs-utils. Использовать отдельную временную папку вне репозитория.

```sh
set -eu
w=$(mktemp -d)
python3 -m tools.framework_audit base "$BASE_ZIP" "$w/data"
python3 -m tools.framework_audit donor "$DONOR_ZIP" "$w/data" --property-output "$w/properties"
```

Эти команды сохраняют входные ZIP. Полные описи и распакованные файлы
остаются закрытыми. В журнал выводятся отдельные имена, значения выбранных
свойств и сводки. CI удаляет временные копии. Скрипт не исполняет
содержимое прошивки и не создаёт установочный пакет.
