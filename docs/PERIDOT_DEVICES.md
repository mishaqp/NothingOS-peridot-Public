# POCO F6. Сравнение четырёх деревьев peridot

При замене `system`, `product` и `system_ext` исчезает часть аппаратной интеграции даже при побайтовом сохранении `vendor` и `odm`. **Главный риск для связи — потеря согласованного комплекта IMS, телефонии и настроек оператора.** Для SystemUI критичны ресурсы экрана, биометрии и Doze. Наличие HAL и успешный [checkvintf](VINTF_PREFLIGHT.md) покрывают только часть этих зависимостей.

## Что именно сравнивалось

Ревизии зафиксированы 19 декабря 2026 года. Для crDroid отдельно выбран последний доступный коммит ветки до конца 8 ноября UTC, даты [контрольного OTA](SOURCES.md). Полный манифест сборки OTA неизвестен. Даже ноябрьская ревизия могла попасть в дерево после начала сборки. Таблицы ниже описывают **исходники и конфигурацию сборки**. Содержимое конкретной прошивки, подписи и состояние телефона нужно проверять отдельно.

| Исходники | Ветка и ревизия | Значимые отличия |
| --- | --- | --- |
| crDroid к дате OTA | `17.0` [c300023][nov] | 15 локальных RRO, включая LineageSDK. Зависимости от общего дерева Xiaomi и SM8635. Отдельная интеграция MiuiCamera в [device.mk][nov] отсутствует. |
| crDroid на дату аудита | `17.0` [a13313e][cr] | Добавлены флаг face unlock и условная сборка MiuiCamera. Удалён LineageSDKOverlayPeridot. [Список зависимостей][deps] выделяет собственную ветку hardware/xiaomi и отдельные деревья камеры. |
| LineageOS | `lineage-24.0` [d06df55][los] | В сравнении с текущим crDroid в device.mk отсутствуют флаг face unlock и подключение MiuiCamera. Исходники устройства совпадают в части интеграции телефонии, UDFPS и датчиков. |
| PixelOS | `seventeen-qpr2` [82275f0][pixel] | CustomSettings вместо LineageSettings. В [зависимостях][pixeldeps] отдельно указаны MiuiCamera и ветка Xiaomi `lineage-23.2`. Отличаются [тайминги SurfaceFlinger][pixelprops] и [контексты][pixelctx] для fingerprint и AuthSecret. |
| Evolution X | `bka` [c0cd11e][evo] | Собственные реализации GNSS, настроек зарядки, Dolby и термоконтроля, разрешения MiuiCamera. [BoardConfig][evoboard] подключает отдельную политику system_ext и задаёт EROFS для odm, vendor и двух DLKM. Формат трёх разделов framework зависит от PRODUCT_RO_FILE_SYSTEM. Применимость этих зависимостей к Android 17 не установлена. |

Файл [proprietary-files.txt][list] побайтово одинаков в обеих ревизиях crDroid, LineageOS и PixelOS. SHA-256 равен `870c884722ba93576de947e4af365420edfaf04876c561294e81a3d6e1a00dbb`. Это общий источник данных. Совпадение трёх проектов само по себе не подтверждает работоспособность. В [Evolution X][evolist] список отличается.

Подсчёт записей по **конечному пути установки** учитывает переименования после `:`, исключает пустые строки, комментарии, параметры после `;` и контрольные суммы после `|`. Дополнительные симлинки не увеличивают число строк. Списки не охватывают модули из исходников, наследуемые пакеты, отдельные деревья камеры и прошивки радиомодема.

| Список | odm | vendor | system_ext | product | system | Всего вне odm и vendor |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| crDroid, LineageOS, PixelOS | 1269 | 1064 | 89 | 10 | 3 | 102 |
| Evolution X | 1219 | 1066 | 88 | 10 | 10 | 108 |

В эти 102 записи crDroid входят 48 библиотек SO, 20 JAR, 16 XML, 11 APK, четыре файла init RC, два исполняемых файла и один профиль seccomp. Это перечень для проверки клиентов и поставщиков. Массовое копирование файлов в Nothing OS может нарушить подписи приложений, загрузочный classpath, SELinux и разделение пространств имён линковщика.

## Связь и службы framework

1. **Телефония и загрузка Java.** [Сборка телефона][nov] добавляет `telephony-ext` и `xiaomi-telephony-stub` в загрузочный classpath. Во втором модуле есть [android.telephony.TelephonyBaseUtilsStub.isMiuiRom()][stub]. Проверять нужно наличие ссылок в DEX, определение класса и метода, включение JAR в фактический classpath ART, XML с Java-библиотеками и совместимость предкомпиляции. Отсутствие JAR с тем же именем не доказывает отсутствие класса. Ошибки загрузки класса при старте телефонии или system_server требуют отдельной трассировки.
2. **IMS и голос.** [Список телефонии][ims] связывает `system_ext` с QtiTelephonyService, QtiTelephony, ims, qcrilmsgtunnel, qcrilhook, `vendor.qti.ims.*`, JNI-библиотеками `libimscamera_jni.so` и `libimsmedia_jni.so`. Для двух библиотек предусмотрены ссылки из `priv-app/ims/lib/arm64`. В `product` находятся uimgbaservice и три библиотеки UIM. Проверять пакеты по AndroidManifest, обязательные uses-library, разрешения в том же разделе, подписи общих UID, JNI-пути, связь с RIL и IMS-демонами. Изменять модем или NV-данные для устранения ошибки Java нельзя.
3. **Защищённые события телефонии.** У QtiTelephony и ims есть сборочная зависимость QtiTelephonyCompat. В [LineageOS Qualcomm common][compat] пакет `org.lineageos.qtitelephony.compat` объявляет защищёнными `org.codeaurora.intent.action.RADIO_POWER_STATE` и `org.codeaurora.intent.action.ESSENTIAL_RECORDS_LOADED`. Нужно искать эти объявления и в других системных пакетах до вывода о нехватке компонента. Проверка привилегий и подписей должна сохраняться.
4. **Выбор служб.** [TelephonyOverlayPeridot][phone] нацеливает `com.android.phone` на MMTEL `org.codeaurora.ims`, RCS `vendor.qti.imsrcs` и GBA `com.qualcomm.qti.uimGbaApp`. [Ресурсы framework][iwlan] задают `vendor.qti.iwlan`, а IWlanService расположен в vendor. [CarrierConfigOverlayPeridot][carrier] содержит правила операторов. Требуются согласованные имена пакетов, зарегистрированные компоненты, интерфейсы сервисов и действующие настройки для каждой SIM. Потеря VoLTE, VoWiFi, SMS или мобильных данных возможна даже при работающем радиомодеме.
5. **QCC, QSPA и WFD.** [Манифест framework][qcc] указывает IQccsyshal 1.2 с экземпляром `qccsyshal`. Сверять [QCC, FrameworksUtilsSysService и qspa_system.rc][qccfiles] вместе с библиотеками и vendor-частью. Для [Wi-Fi Display][wfd] предусмотрены WfdCommon в загрузочном classpath, WfdService, wfdservice64 и профиль seccomp. [Совместимость Java][wfdpatch] включает четырёхаргументную перегрузку `ExtendedRemoteDisplay.listen`. Отсутствие перегрузки опасно при вызове клиентом. Это отдельная проверка от подключения к сети Wi-Fi.

## Наложения ресурсов и SystemUI

В [ноябрьском дереве RRO][rro] модули распределены по признакам `vendor`, `product_specific` и `system_ext_specific` в Android.bp. Здесь приведены имена модулей без общего суффикса Peridot и с указанием региональных вариантов.

| Раздел | Модули | Последствие замены framework |
| --- | --- | --- |
| vendor | Framework, SystemUI, Settings, SettingsProvider POCO и Redmi, Wifi общий, POCO и Redmi, Nfc, SecureElement | Десять модулей остаются на устройстве. Имена, типы ресурсов, targetName и правила overlayable у получателей могут измениться. |
| product | Telephony, CarrierConfig, Aperture, LineageSDK | Требуется эквивалент настроек телефонии и операторов. Наложения Aperture и LineageSDK имеют смысл только при наличии соответствующих пакетов. |
| system_ext | LineageSettings | Нужна проверка существования ресурсов в Settings донора. |

Нужна проверка системных RRO из всех разделов, включая конкурирующие настройки донора. Наличие файла APK ещё не означает успешный `idmap`. Следует учитывать действующий порядок загрузки OverlayConfig, подписи и политику для конкретного ресурса. У [обоих вариантов SettingsProvider][settings] в исходниках совпадает пакет `com.android.settingsproviders.peridot.poco`. Для Redmi добавлено условие `ro.boot.hwc=CN`. До анализа собранных манифестов и фактически отфильтрованных RRO это потенциальный конфликт. Применять общий запрет по повтору имени APK было бы преждевременно.

[ODM][props] загружает свойства по `ro.boot.hwc`. Значения GL и IN соответствуют POCO F6 24069PC21G и 24069PC21I, CN соответствует Redmi Turbo 3 24069RA21C. Регион, аудиовариант `cliffs`, вариант медиа `_cliffs_v0` и SKU манифеста VINTF используются разными механизмами. Проверка только пустого VINTF SKU не охватывает все региональные настройки.

## Аппаратные зависимости и проверки

| Узел | Что найдено в исходниках peridot | Что требуется проверить при интеграции |
| --- | --- | --- |
| Камера | [Поставщик QTI и файлы камеры][camera] в ODM, `camera.qcom.so`, `camera.xiaomi.so`, CHI и плагины. [Контексты сервисов][svc] для QuickCamera и AON с экземпляром `miaonservicehal`. [Aperture][aperture] отдельно включает дополнительные камеры. | Сохранить калибровки persist и комплект ODM. Проверить перечисление камер Camera2, открытие основной, сверхширокоугольной и фронтальной камер, видео, фонарик и видеосвязь. Тип SELinux для отсутствующей службы постобработки не создаёт эту службу. |
| Биометрия | [Vendor][fp] задаёт оптический UDFPS с центром 610×2437 и радиусом 105. [Сервис Xiaomi][fphal] читает геометрию, [обработчик peridot][udfps] синхронизирует касание, локальную подсветку и события дисплея. | Проверить дисплей и масштаб координат в SystemUI, касания, AOD и выключение HBM при отмене. Сохранить `libudfpshandler.so`, узлы касания и дисплея, контексты persist и KeyMint. Объявление face unlock в новом дереве не доказывает наличие оборудования Nothing. |
| NFC и защищённый элемент | [NXP][nov], eSE1 в [манифесте][manifest], NXP AuthSecret, Weaver и StrongBox. [NfcCustomization][nfc] ориентирован на `com.android.nfc`, [ресурс][nfccfg] указывает peridot, [SecureElement][se] ожидает VINTF. | Проверить фактический APK в активном модуле NFC, OMAPI, системные разрешения, маршрутизацию eSE и UICC для региона. Отдельно проверять доступность NFC и соответствие требованиям платёжного приложения. |
| Bluetooth | HIDL HCI 1.1 и QTI Bluetooth Audio 2.1 в [манифесте][manifest]. Параметры BAP, CCP, CSIP, HAP, MCP, VCP различаются в [product][btp] и [vendor][btv]. LE Audio offload задаётся в [system_ext][bte]. | Сопоставить итоговые свойства Android 17, Bluetooth APEX, профили и Audio HAL. Проверить спаривание, A2DP, микрофон HFP во время вызова, BLE и переподключение. Перенос одного набора значений может изменить доступные профили. |
| Wi-Fi | [Модули ядра][kernel] QCA6750, конфигурация WCNSS, hostapd и wpa_supplicant. [WifiCustomization][wifi] ожидает `com.android.wifi.resources`. [Init][init] включает калибровку WLAN и nv_mac. | Сверить ресурсы Wi-Fi APEX, поддержку частот, регион, MAC, STA, точку доступа, P2P и переходы VoWiFi. Флаг диапазона в RRO не подтверждает доступность частоты в данной стране. |
| GNSS | [AIDL-служба QTI][gps] в ODM, конфигурация и вспомогательные процессы в vendor. [Qualcomm common][qcom] создаёт ссылки RFS. Evolution X [подключает собственный комплект][evogps]. | Сохранить сочетание конфигурации, модема, RFS и GNSS-провайдера из базы. Проверить XTRA, холодный старт, разрешения и повторный поиск после сна. Не подмешивать комплект Evolution X. |
| Звук и приближение | [Аудио HAL][manifest] HIDL 7.1, эффекты 7.0. [Init][init] задаёт аудиосокеты для аудиослужбы и службы датчиков, а также перезапуск audioserver при рестарте HAL. [Датчики][sensors] включают ультразвуковое приближение. [Политика][sensorpolicy] разрешает взаимодействие процессов. | Проверить выбор `audio/sku_cliffs`, PAL, AGM, DSP, эффекты, запись, гарнитуру, USB, разговорный динамик и гашение экрана при звонке. Рестарт аудиослужбы способен затронуть сразу несколько функций. |
| Зарядка и энергосбережение | В [device.mk][nov] присутствуют QTI Health, Lineage Health и Power HAL libperfmgr. Для управления быстрой зарядкой указан узел `fastcharge_enable`. [Init][init] импортирует batterysecret и запускает обработку подсказок Power HAL после завершения загрузки. | Проверить индикацию тока и температуры, поведение при зарядке в выключенном состоянии, ограничения и сон. Не подменять драйвер зарядки, не принуждать режимы через sysfs. |
| Термоконтроль | [mi_thermald и профили][thermal] охватывают камеру, зарядку, регион IN и другие сценарии. [Init][init] задаёт начальный режим и уведомляет о завершении загрузки. В [политике][ctx] отдельно размечены ограничения вспышки и Wi-Fi. | Сверить регистрацию Thermal HAL и профиль региона, события ThermalService, снижение частоты и работу защиты под нагрузкой. Сохранить работающие ограничения, не принимать старт демона за достаточное доказательство. |
| Датчики, AOD и карман | [Multi-HAL][sensors] включает четыре библиотеки. [Сенсоры Xiaomi][xmsensors] публикуют `org.lineageos.sensor.double_tap`, `single_tap` и `udfps` с тем же префиксом. [Уведомители][notifiers] обращаются к `xiaomi.sensor.aod` и `xiaomi.sensor.nonui`. [SystemUI][sysui] выбирает `xiaomi.sensor.oem_pocket` с порогом 5. | Проверять выбранные имена и типы с учётом RRO, регистрацию событий и прекращение подписок во сне. Проверить ложные пробуждения, двойное касание, автояркость и приближение. |
| Экран | [Конфигурация framework][fw] задаёт пиковые 120 Гц и шкалу яркости 15–16383. [SystemUI][sysui] предпочитает 120 Гц на экране блокировки. [Профиль панели][display] установлен для трёх display ID, содержит отображение в ниты и порог HBM 5882 лк. | Проверить выбор профиля по фактическому display ID, вырез, скругления, частоты 60/120 Гц, AOD, HBM и ограничения температуры. Тайминги 144–240 Гц в свойствах SurfaceFlinger не подтверждают такие режимы панели. |

## Совместимость двоичных компонентов

[Сценарий извлечения crDroid][fix] фиксирует адаптации при подготовке самой базы. Повторять их над полученным OTA без доказательства конкретной потери ABI опасно. В первую очередь нужны проверки ELF и пространств имён для следующих связей.

* Камера и дисплей зависят от сочетания `android.hardware.graphics.allocator-V2-ndk.so`, `libtinyxml2-v34.so` и `libprocessgroup_shim.so`. У части плагинов отдельные зависимости Ultra HDR. Сканирование только исполняемого файла поставщика пропускает плагины, которые он загружает позже.
* Для аудио важен `libaudioroute-v34.so`, для xtra-daemon предусмотрен `libbinder_shim.so`. Для WFD и QCC в system_ext фигурируют `android.media.audio.common.types-V5-cpp.so` и `libprotobuf-cpp-full-21.7.so`.
* До вывода об ошибке сравнить обе стороны с базой по архитектуре, SONAME, DT_NEEDED, разрешению импортируемых символов и их версий, путям симлинков и доступным через linkerconfig пространствам имён. [Найденные в APEX поставщики][stage] покрывают совпадение имён. Отдельно анализировать загрузку через dlopen и JNI. Не добавлять заглушки без доказанного контракта.

## Условия безопасной загрузки и установки

* [BoardConfig][board] использует платформу pineapple, GKI peridot, заголовок загрузочного образа v4, списки модулей для первой стадии, recovery и DLKM. Общая платформа недостаточна для идентификации устройства. Сохранить ядро, DTB, DTBO, ramdisk, firmware и оба DLKM вместе. В [матрице Xiaomi][xm] и [матрице Qualcomm][qm] описаны широкие семейства HAL. Для нашего [расширения VINTF][extension] используются версии, сверенные с целевыми манифестами. Общий каталог интерфейсов не доказывает наличие всех служб на POCO F6.
* В [текущем crDroid][genfs] убрана дублирующая метка SELinux для extcon. Связь этой правки с двумя конфликтами sysfs в [нашем эксперименте][pol] не установлена. Нужны совпадения пути и файловой системы, проверка всех сохранённых контекстов и обращений, действующая политика Enforcing без исключений для проблемных доменов. Отдельно проверять сопоставление служб Binder, hwservice, свойств и меток файлов.
* В [fstab][fstab] для семи логических разделов есть варианты EROFS и ext4, выбор слота и первая стадия монтирования. По BoardConfig crDroid размер super равен 9 126 805 504 байтам, лимит группы 9 122 611 200 байтам. Успешная Virtual A/B OTA дополнительно требует места для COW, работоспособных snapuserd, update_engine и завершения слияния снимков. Нельзя выводить достаточность места из одной разности размеров.
* `/data` и `/metadata` используют F2FS. Требуются FBE v2, inlinecrypt с аппаратно обёрнутыми ключами, шифрование метаданных, каталог ключей vold и файловые контрольные точки. Проверять совместимость первой стадии, vold, KeyMint и точной версии OrangeFox с этими параметрами. Не заменять fstab, не форматировать и не расшифровывать разделы для обхода несовместимости.
* В конфигурациях [crDroid][avb], [LineageOS][lavb], [PixelOS][pavb] и [Evolution X][eavb] встречаются тестовые ключи AVB и флаги, отключающие проверки. **Для порта эти настройки неприемлемы.** Фактические флаги, цепочки, корни доверия и индексы отката необходимо читать из образов и сверять с доверенной конфигурацией. В crDroid к `vbmeta_system` отнесён также `system_dlkm`, при этом fstab для него начинает проверку с `vbmeta`. Проверять нужно достижимость дескрипторов по всей цепочке. Подпись пакета OTA и проверка загрузчиком решают разные задачи.
* В [ноябрьском BoardConfig][avb] дата VENDOR_SECURITY_PATCH указана отдельно от уровня исправлений Android. [Для выбранной пары][stage] уровень framework донора старше контрольного. Дата vendor в исходниках и строка BuildFingerprint не позволяют повышать заявленный уровень безопасности. Прежде чем рассматривать [установку одним ZIP][ota], нужны подтверждённая совместимая пара, доверенные подписи, проверка слотов, защиты от отката и recovery на устройстве.

## Дополнительный ориентир для миграции с Neoteric OS

В [метаданных сборки Yuki от 6 декабря 2026 года][yuki] указаны Neoteric OS 5.0 для peridot, Android 17 (SDK 37), SPL 2026-11-05, размер 3 966 479 781 байт и SHA-256 `4ea52571b9ee7bfa5374b86e40ce839bff4627e6bd43f6f829093aa4f8580236`. Это отдельный [канал обновлений][yukichannel]. В [каталоге Neoteric-OS/OTA][neoota] на момент проверки ветки 4.0 и 5.0 указывали на один коммит, где для peridot указан выпуск 4.0 от 12 июня. По названию ROM и дате нельзя удостоверить происхождение ZIP, его подпись или точное соответствие установленному выпуску.

[Журнал изменений Yuki][yukichange] описывает свой сервис зарядки и поддержку Lineage Health V2, настройки ADPF для камеры и отпечатка, Dolby, виброотклик, 5G CarrierConfig и режим 120 Гц. При смене ROM перенос настроек питания и фоновых служб между системами требует отдельной проверки. Заявленный уровень исправлений этого выпуска выше, чем у донора Nothing OS и контрольного crDroid. Возможность перехода с этой сборки с сохранением данных не подтверждена.

[Дерево ettasrinith][neoett] и [дерево xiaomi-8635-clo][neoclo] рассматриваются как независимые варианты. Связь их конкретных ревизий со сборкой Yuki не установлена. В [первом fstab][neoettfs] и [втором fstab][neoclofs] совпадают параметры шифрования `/data`, однако в первом BoardConfig индекс отката boot помещён в позицию 4 и предусмотрены отдельные позиции для dtbo и vendor_boot, во втором boot соответствует позиции 3. Сравнение фактических цепочек AVB, индексов, ключей OTA, подписей системных пакетов и состояния снимков обязательно даже между выпусками одного SDK.

## Источники и права

Исходники прочитаны как техническая документация. Код этих деревьев не запускался и не переносился. В изученных device.mk и BoardConfig.mk четырёх проектов указана Apache-2.0. Многие RRO и файлы hardware/xiaomi также имеют заголовки Apache-2.0. В [fstab][fstab] и [манифесте Qualcomm][qcc] действуют собственные условия The Linux Foundation с требованиями сохранения уведомлений и ограничением использования имён. Условия конкретного файла важнее лицензии соседнего компонента. Публичный список извлекаемых файлов не предоставляет права на распространение соответствующих бинарных компонентов.

[aperture]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/ApertureOverlayPeridot/res/values/config.xml
[avb]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/BoardConfig.mk#L230-L258
[board]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/BoardConfig.mk
[bte]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/props/system_ext.prop
[btp]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/props/product.prop
[btv]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/props/vendor.prop#L43-L60
[camera]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt#L298-L626
[carrier]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/CarrierConfigOverlayPeridot/res/xml/vendor.xml
[compat]: https://github.com/LineageOS/android_hardware_qcom-caf_common/blob/9ef87ff96333c013cd9376e43477685397e926f6/qtitelephony-compat/AndroidManifest.xml
[cr]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/a13313ec0a25300932859790680292f007f19e38/device.mk
[ctx]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/sepolicy/vendor/file_contexts
[deps]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/a13313ec0a25300932859790680292f007f19e38/crdroid.dependencies
[display]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/configs/display/displayconfig.xml
[eavb]: https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/BoardConfig.mk#L245-L267
[evo]: https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/device.mk
[evoboard]: https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/BoardConfig.mk
[evogps]: https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/device.mk#L226-L248
[evolist]: https://github.com/Evolution-X-Devices/device_xiaomi_peridot/blob/c0cd11e4f09126f1c26d03b3fda3c78d62080440/proprietary-files.txt
[extension]: ../port/system/etc/vintf/compatibility_matrix.peridot.xml
[fix]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/extract-files.py#L90-L368
[fp]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/props/vendor.prop#L76-L77
[fphal]: https://github.com/crdroidandroid/android_hardware_xiaomi_peridot/blob/b520cc285748b0205ec8202f503fc9d6128b3496/aidl/fingerprint/Fingerprint.cpp
[fstab]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/rootdir/etc/fstab.qcom
[fw]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/FrameworkOverlayPeridot/res/values/config.xml
[genfs]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/commit/a13313ec0a25300932859790680292f007f19e38
[gps]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt#L1595-L1620
[ims]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt#L1963-L2033
[init]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/rootdir/etc/init.peridot.rc
[iwlan]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/FrameworkOverlayPeridot/res/values/config_telephony.xml
[kernel]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/BoardConfig.mk#L83-L169
[lavb]: https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/BoardConfig.mk#L230-L258
[list]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt
[los]: https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/device.mk
[manifest]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/configs/hidl/manifest_vendor.xml
[neoclo]: https://github.com/xiaomi-8635-clo/device_xiaomi_peridot-CLO/blob/4a1756eca03679fc35ee60dbc609a8009dfd6cac/BoardConfig.mk#L259-L286
[neoclofs]: https://github.com/xiaomi-8635-clo/device_xiaomi_peridot-CLO/blob/4a1756eca03679fc35ee60dbc609a8009dfd6cac/rootdir/etc/fstab.qcom#L57-L59
[neoett]: https://github.com/ettasrinith/android_device_xiaomi_peridot/blob/25cd49d5b24b8d79e2a3d56ead03c01c936223c3/BoardConfig.mk#L211-L249
[neoettfs]: https://github.com/ettasrinith/android_device_xiaomi_peridot/blob/25cd49d5b24b8d79e2a3d56ead03c01c936223c3/rootdir/etc/fstab.qcom#L57-L59
[neoota]: https://github.com/Neoteric-OS/OTA/blob/d00afc127a5b7758d53fd657de955eec669da43b/peridot/ota.json
[nfc]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/NfcOverlayPeridot/AndroidManifest.xml
[nfccfg]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/NfcOverlayPeridot/res/values/config.xml
[notifiers]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/tree/c3000231e21c0a8da00cd08a8583fa3d9617baf6/sensors/notifiers
[nov]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/device.mk
[ota]: ORANGEFOX_PORT.md
[pavb]: https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/BoardConfig.mk#L230-L258
[phone]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/TelephonyOverlayPeridot/res/values/config.xml
[pixel]: https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/device.mk
[pixelctx]: https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/sepolicy/vendor/file_contexts
[pixeldeps]: https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/custom.dependencies
[pixelprops]: https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/props/vendor.prop
[pol]: POLICY_EXPERIMENT.md
[props]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/tree/c3000231e21c0a8da00cd08a8583fa3d9617baf6/props
[qcc]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/configs/hidl/framework_manifest.xml
[qccfiles]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt#L1855-L1948
[qcom]: https://github.com/LineageOS/android_hardware_qcom-caf_common/blob/9ef87ff96333c013cd9376e43477685397e926f6/common.mk
[qm]: https://github.com/LineageOS/android_hardware_qcom-caf_common/blob/9ef87ff96333c013cd9376e43477685397e926f6/vendor_framework_compatibility_matrix.xml#L762-L777
[rro]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/tree/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay
[se]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/SecureElementOverlayPeridot/res/values/config.xml
[sensorpolicy]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/sepolicy/vendor/hal_sensors.te
[sensors]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/configs/sensors/hals.conf
[settings]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/tree/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/SettingsProviderOverlayPeridot
[stage]: STAGE_9.md
[stub]: https://github.com/crdroidandroid/android_hardware_xiaomi_peridot/blob/b520cc285748b0205ec8202f503fc9d6128b3496/telephony/src/android/telephony/TelephonyBaseUtilsStub.java
[svc]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/sepolicy/vendor/service_contexts
[sysui]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/SystemUIOverlayPeridot/res/values/config.xml
[thermal]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt#L2382-L2438
[udfps]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/udfps/UdfpsHandler.cpp
[wfd]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/proprietary-files.txt#L2516-L2548
[wfdpatch]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/blob-patches/WfdCommon.patch
[wifi]: https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/overlay/WifiOverlayPeridot/AndroidManifest.xml
[xm]: https://github.com/crdroidandroid/android_hardware_xiaomi_peridot/blob/b520cc285748b0205ec8202f503fc9d6128b3496/vintf/xiaomi_framework_compatibility_matrix.xml
[xmsensors]: https://github.com/crdroidandroid/android_hardware_xiaomi_peridot/blob/b520cc285748b0205ec8202f503fc9d6128b3496/sensors/v2/Sensor.h
[yuki]: https://github.com/Inventor365/evolution-peridot/blob/5887edb1d70364d94c3e92872b27b48d5696d03d/peridot.json
[yukichange]: https://github.com/Inventor365/evolution-peridot/blob/5887edb1d70364d94c3e92872b27b48d5696d03d/changelog_2026_12_06.txt
[yukichannel]: https://github.com/Inventor365/android_vendor_neoteric/commit/fcc74ef4bb1534ffff98d7234d307fd76cf9c820
