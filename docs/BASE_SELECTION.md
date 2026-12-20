# Аппаратная основа POCO F6 для Android 17

## Решение на 20 декабря 2026 года

Первый кандидат для независимой проверки — **официальная LineageOS 24.0
для peridot**. Издатель публикует отдельный ключ проверки OTA. Его
отпечаток совпадает с одним из ключей обеих рассматриваемых версий
OrangeFox. Этот факт позволяет проверять происхождение оригинального
архива. Доверие к модифицированному порту потребует собственной схемы
подписи. В качестве второго контроля выбрана PixelOS 17.0.

После проверки реальных OTA исходным эталоном остаётся [crDroid
13.1](SOURCES.md). У всех трёх проектов в исходниках есть флаги отключения
AVB, а в скомпилированной политике по девять permissive-доменов.
Для отдельной проверки строгой SELinux подходит [Neoteric 120951](PERIDOT_STORAGE.md).
Её политика скомпилирована без permissive-доменов. Блокировки AVB сохраняются.
Готовность к установке не подтверждена ни для одного сочетания
аппаратных разделов, framework Nothing и recovery. Перенос загрузчика,
firmware и радиомодема между моделями или регионами исключён.

## Зафиксированные полные OTA

| Признак | LineageOS | PixelOS |
| --- | --- | --- |
| Имя | `lineage-24.0-20261127-nightly-peridot-signed.zip` | `PixelOS_peridot-17.0-20261115-0503.zip` |
| SDK и SPL по каталогу | 37, 2026-11-01 | 37, 2026-11-01 |
| Время сборки по каталогу, Unix | 1795753362 | 1794718799 |
| Длина архива в байтах | 2 519 296 207 | 3 818 467 039 |
| SHA-256 по каталогу | `316e64bc4f7330d3026eb7fd5f04946c8a5d10a43a9035951f5f5a5a87f0fb93` | `b6f0e973828c27029aed59f3691df52c9b09ede9e5365795c619413a013abff5` |
| Источник | [Служба обновлений LineageOS](https://download.lineageos.org/api/v2/devices/peridot/builds) и [результат запроса в Actions](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595163350/job/156117477411) | [Официальный каталог](https://github.com/PixelOS-AOSP/official_devices/blob/7ce30df75f881be59fbaa6578a9ebd9bbb52be65/API/devices/peridot.json) и [метаданные обновления](https://github.com/PixelOS-AOSP/official_devices/blob/7ce30df75f881be59fbaa6578a9ebd9bbb52be65/API/updater/peridot.json) |

Даты исправлений в этих двух записях совпадают с crDroid и предшествуют
[проверенной Neoteric 120951](PERIDOT_STORAGE.md) с SPL 2026-11-05.
У установленной системы могут быть другие ограничения. Проверять нужно
сам архив, его подпись, фактическое содержимое, дату обновлений каждой
части системы и индексы отката для устройства. Более свежая дата сборки
сама по себе не разрешает переход.

### Обнаружение LineageOS

В [официальном расписании](https://github.com/LineageOS/hudson/blob/e77c3abe9869941cc8457c75c4ef27f94a7dcff9/lineage-build-targets#L178)
для peridot указаны еженедельные сборки `userdebug` ветки 24.0.
[Карточка POCO F6](https://github.com/LineageOS/lineage_wiki/blob/ad1e73eba4c7d32e6ebb58215acf375069549f78/_data/devices/peridot_variant1.yml)
относится к моделям 24069PC21G и 24069PC21I, ядру 6.1 SM8635 и
обновлениям A/B. Она указывает требование firmware Android 15/16 и
включение firmware в поставку. Наличие каждого такого раздела в
конкретном payload подлежит независимой проверке.

[Инструмент обнаружения](../tools/lineage_discovery.py) использует
[адрес сервера из приложения обновлений](https://github.com/LineageOS/android_packages_apps_Updater/blob/e04a26328ec54a848fbec7762f2f06d268667591/app/src/main/res/values/strings.xml#L27)
и [формат JSON этого приложения](https://github.com/LineageOS/android_packages_apps_Updater/blob/e04a26328ec54a848fbec7762f2f06d268667591/README.md).
Его можно запустить из корня проекта.

```sh
python3 -m unittest discover -s tests -p test_lineage_discovery.py -v
python3 -m tools.lineage_discovery
```

Первый локальный запрос к API вернул 403. После изменения сетевых настроек
облака повторный запрос и отдельное задание `lineage` в Actions прочитали
две записи и выбрали указанную выше по времени сборки. Другие задания
этого запуска относятся к донору. Загрузка ZIP при обнаружении не
проводится. В вывод проходят только проверенные поля, имена сборок peridot
и адреса HTTPS доменов download.lineageos.org или mirrorbits.lineageos.org
без параметров запроса. При противоречивых данных для выбранного выпуска
инструмент останавливается. Ответ каталога со временем изменится. Для
повторного испытания использовать закреплённые размер и SHA-256.

### Сопоставление ключа с OrangeFox

В [проекте проверки LineageOS](https://github.com/LineageOS/update_verifier/tree/9ffcf56a0fe152467da2971f0e6b2b79a42f7890)
опубликован открытый ключ. Для сравнения использован его DER в формате
SubjectPublicKeyInfo. Файл PEM в формате PKCS#1 имеет другую сумму.

```sh
set -eu
w=$(mktemp -d)
curl -fsS --proto '=https' --max-filesize 16384 \
  https://raw.githubusercontent.com/LineageOS/update_verifier/9ffcf56a0fe152467da2971f0e6b2b79a42f7890/lineageos_pubkey \
  -o "$w/public.pem"
echo "07ba6d6614f6c118bb448a662d0777d7cf894a4096490b5bd062566055125290  $w/public.pem" | sha256sum --check
openssl pkey -pubin -in "$w/public.pem" -outform DER -out "$w/spki.der"
echo "0848ca38cb604887cea216a7f39d7dd62bad20b513cfdeff357ece4e731d6372  $w/spki.der" | sha256sum --check
```

Эта вторая сумма совпала с первой записью `otacerts.zip` у
[OrangeFox R12.0_9_crypto и R12.0_10_crypto](KYNE_AUDIT.md). При проверке
оригинальной OTA LineageOS подтверждены подпись ZIP этим ключом, подписи
payload и его метаданных и внутренняя согласованность цепочки AVB.
Наличие открытого ключа в архиве recovery не устанавливает, какой
путь верификации реально сработает. Заменённые разделы меняют payload
и подпись ZIP. Ключи проекта LineageOS не доступны для подписания порта.
Не устранены риски сценариев установки OrangeFox, повторной записи recovery,
очистки состояния OTA и открытого тестового сертификата.

### Второй контроль PixelOS

В [метаданных обновления](https://github.com/PixelOS-AOSP/official_devices/blob/7ce30df75f881be59fbaa6578a9ebd9bbb52be65/API/updater/peridot.json)
рядом с полным пакетом есть инкрементальное обновление размером
95 928 230 байт. Оно не подходит для независимого восстановления всех
разделов. Для пяти дополнительных образов опубликованы отдельные длины
и SHA-256. Их можно сверить с восстановленными boot, init_boot, vendor_boot,
dtbo и recovery того же выпуска. [Инструкция PixelOS](https://github.com/PixelOS-AOSP/official_devices/blob/7ce30df75f881be59fbaa6578a9ebd9bbb52be65/API/instructions/peridot.md)
указывает firmware Android 15 / HyperOS 2, отдельную подготовку
загрузочных разделов и форматирование данных при переходе. Эти условия
нельзя переносить на проект или трактовать как подтверждение работы
одного ZIP с сохранением данных.

## Условия на уровне исходников

Для сопоставления использованы ревизии, доступные к датам OTA.
Принадлежность точных коммитов к выпущенным ZIP не подтверждена.

| Дерево и ревизия | Значимые параметры |
| --- | --- |
| [crDroid c300023](https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/BoardConfig.mk#L173-L258) | Контроль. Флаги AVB 3 подтверждены также на [реальной OTA](ORANGEFOX_PORT.md) |
| [LineageOS d06df55](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/BoardConfig.mk#L173-L258) | Полный BoardConfig.mk побайтово совпал с ноябрьским crDroid. SHA-256 `6c95f4e94d94985e6301cde9ee4f29924f2a8fb8039c2466290a78c83f34398c` |
| [PixelOS 295cef3](https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/295cef3caa9b1e3f59b2d9dd2802b2c90b9f7c19/BoardConfig.mk#L173-L280) | В BoardConfig.mk отличается подключение MiuiCamera. Конфигурация AVB и размеры разделов совпали |

В трёх деревьях одинаковы следующие файлы.

| Файл | SHA-256 |
| --- | --- |
| [proprietary-firmware.txt](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/proprietary-firmware.txt) | `a570f183d8227de2fa23c8bda835b7e6c5d2e406efa1e13556bcf3f55212222f` |
| [proprietary-files.txt](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/proprietary-files.txt) | `870c884722ba93576de947e4af365420edfaf04876c561294e81a3d6e1a00dbb` |
| [rootdir/etc/fstab.qcom](https://github.com/LineageOS/android_device_xiaomi_peridot/blob/d06df5534d003efc0d8a98fe030ae509c685eac5/rootdir/etc/fstab.qcom) | `1ce04368552e228242ffc4b30c93b45d0712c65e8d17084bf64ec1cb0ebbd0a1` |

В списке источников firmware указан `OS3.0.4.0.WNPMIXM` для
незакреплённых компонентов. В BoardConfig указан vendor SPL 2026-02-01.
Источник двоичных файлов, требуемая до установки версия firmware и SPL
Android обозначают разные характеристики. Состав и контрольные суммы
самих образов из таких списков вывести нельзя. Сходство деревьев
объясняет, почему замена одного готового ZIP другим не гарантирует
исправление AVB или SELinux. Значение `--flags 3` в исходниках требует
проверки готового корневого vbmeta. Сведения о тестовых ключах в файлах
конфигурации не устанавливают фактические ключи релиза.

Для собственной сборки нужны согласованные исходники peridot с
production-политикой без permissive-доменов, штатные FBE и KeyMint,
неизменённые калибровки, загрузочные компоненты и HAL POCO F6. Требуются
действительные подписи и проверка целостности всей цепочки, соответствие
индексов отката и контроль места под snapshots. Результаты
[анализа политики](POLICY_EXPERIMENT.md) и [проверки хранилища](PERIDOT_STORAGE.md)
нужно воспроизводить отдельно для каждого кандидата.

## Результаты на реальных образах

[Проверка 50595395132](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132)
использует [закреплённые архивы](../tools/peridot_source.py).
Проверены размер и SHA-256, метаданные полной A/B OTA, подписи ZIP и
обоих диапазонов payload, дескрипторы и подписи AVB. В таблице приведены
ядро из загрузочного образа, тип сборки по свойствам пяти разделов,
число принятых уникальных меток из 15 файлов и число permissive-доменов
в политике, скомпилированной на хосте. Столбец «Бюджет» получен вычитанием
размеров odm, vendor, system_dlkm и vendor_dlkm из лимита группы
9 122 611 200 байт. В него ещё должны поместиться system, system_ext и
product. Свободное место под снимки по этой величине оценивать нельзя.

| Проверка | Ядро | Тип | Метки | Permissive | Бюджет, байты |
| --- | --- | --- | ---: | ---: | ---: |
| [crDroid](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132/job/156118182793) | `6.1.174-g0edbd843260b` | user | 2 367 | 9 | 6 107 070 464 |
| [LineageOS](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132/job/156118182956) | `6.1.182-g3e8a8881854c` | userdebug | 2 360 | 9 | 6 109 528 064 |
| [PixelOS](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132/job/156118182840) | `6.1.182-g5df413115c80` | userdebug | 2 361 | 9 | 6 106 316 800 |
| [Neoteric 120951](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595395132/job/156118182603) | `6.1.182-Andromeda-v7` | user | 2 306 | 0 | 6 033 842 176 |

У crDroid, LineageOS и PixelOS совпали наборы явных permissive-деклараций.
Шесть находятся в vendor, две в system_ext и одна в system. Не было
отклонённых меток при проверке libsepol. Перенос vendor от LineageOS
или PixelOS оставил бы ту же проблему строгой политики. Во всех четырёх
вариантах [fstab](PERIDOT_STORAGE.md) из vendor, vendor_boot и recovery
совпали с исходной таблицей peridot. Подтверждены FBE v2, wrapped keys,
шифрование metadata и checkpoint на уровне файловой системы.

У четырёх OTA в корневой vbmeta обнаружены ненулевые флаги. В отчёте
этого запуска указана категория `nonzero_flags_vbmeta`. Точное значение 3
ранее подтверждено на crDroid и Neoteric отдельно. У первых трёх дочерний раздел
recovery имеет нулевые флаги и индекс отката 1793491200. Нулевые флаги
дочернего узла не устраняют нарушение у корневого. Ключ OTA LineageOS
совпал с опубликованным SPKI. Для PixelOS получен SPKI
`03e59658795efbf66bebb65b930803f09f5f94f34ed8d92a4d158973c1b399e4`.
Независимая привязка ключа PixelOS к издателю пока отсутствует.
Хеш recovery PixelOS совпал с опубликованным значением. Отдельно
см. [требования к recovery](RECOVERY_PATH.md).

В Neoteric 120951 не найдено явных permissive-деклараций ни в одном
из пяти разделов, после компиляции число permissive-доменов также равно
нулю. Все 2 306 меток приняты. Это свойство конкретной политики.
Режим ядра после загрузки на телефоне и совместимость с Nothing OS
остаются непроверенными. По сравнению с crDroid доступно на 73 228 288
байт меньше до размещения framework. Подтверждены отдельный индекс
отката recovery 1793836800 и прежний открытый ключ OTA. Дополнительные
ограничения связаны с [четырьмя дескрипторами SHA-1, составом firmware и
более поздним SPL](PERIDOT_STORAGE.md). Исправление конфигурации трёх
общедоступных деревьев ниже не применялось к Neoteric.

В [сравнении с Asteroids](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50597285188/job/156124084013)
выявлены дополнительный конфликт genfs для `proc /sys/vm/swappiness`
и 12 отсутствующих в матрице экземпляров HAL. Набор из 11 для crDroid
не соответствует этой системе. У Neoteric дополнительно заявлен
`IDuckRkp`. Присутствие записи не подтверждает работу службы на телефоне.
Не переносим её и не подменяем аппаратную аттестацию. Оба расхождения
блокируют использование этой базы с текущими изменениями.
Интеграция проверяет отпечатки полного комплекта из 14 разделов crDroid
и трёх целевых разделов Asteroids. Neoteric служит отдельным контролем
для миграции и сравнения.

## Исправление конфигурации AVB в исходниках

[Инструмент подготовки BoardConfig](../tools/strict_avb_source.py)
проверяет тип Git-объекта, ревизию и SHA-256 исходного BoardConfig.mk.
Исходник берётся напрямую из закреплённого коммита. Изменения рабочего
дерева в него не подмешиваются. Вне репозитория создаётся только файл
`device/xiaomi/peridot/BoardConfig.mk` с сохранением лицензии Apache-2.0
и исходных уведомлений. Ввод не меняется. Никаких операций с образами,
закрытыми ключами или устройством нет.

- Удаляется исходная строка отключения проверок. Используются исходное
  `BOARD_AVB_ENABLE := true`, алгоритм SHA256_RSA2048 и прежний состав
  vbmeta_system. Для всех семи логических разделов явно задан SHA-256
  деревьев хешей. В исходнике это было задано только для трёх разделов.
- Индексы boot, recovery и vbmeta_system по-прежнему берутся из
  PLATFORM_SECURITY_PATCH_TIMESTAMP с позициями 3, 1 и 2. Проверяются
  наличие этой переменной и сохранение привязок. Значение для конкретного
  выпуска и его допустимость на устройстве проверяются отдельно.
- Заменены четыре прямых пути к тестовому ключу. Для последующей частной
  сборки требуется явная переменная Make `PERIDOT_AVB_KEY_DIR` с абсолютным
  каноническим путём вне корня исходников и отдельными путями
  `vbmeta.pem`, `boot.pem`, `recovery.pem`, `vbmeta_system.pem`.
  При отсутствии каталога или любого пути, символьной ссылке, сборке
  userdebug/eng или изменении проверяемых параметров в подключённых
  файлах Make останавливается. Наличие путей не доказывает пригодность
  содержимого или доверие к ключам. Ввод секретов в Actions не нужен.

Для воспроизведения нужны Python, Git и GNU Make. Этот пример скачивает
только открытый коммит дерева устройства. Для кэшированного репозитория
укажите его в `--repo` и опустите `--fetch`.

```sh
set -eu
python3 -m unittest discover -s tests -p test_strict_avb_source.py -v
w=$(mktemp -d)
for source in crdroid lineage pixelos; do
  python3 -m tools.strict_avb_source --source "$source" --fetch \
    --repo "$w/cache-$source" --output "$w/strict-$source"
done
```

Для повторной проверки с Android 17 можно добавить `--ckati` и
`--core-makefile`. Ниже использованы [исполняемый файл и две библиотеки
Linux x86_64](https://github.com/aosp-mirror-neo/platform_prebuilts_build-tools/tree/9b6c8c6a2f582a9d7817fd8275c8014959c60cc4/linux-x86)
из Android 17.0.0_r1 и [правила AVB из LineageOS 24](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/core/Makefile#L5010-L5202).
Инструмент проверяет закреплённые SHA-256 перед использованием
каждого файла. Этот пример использует
кэши предыдущего шага из той же оболочки.

```sh
set -eu
tools="$w/linux-x86"
url=https://raw.githubusercontent.com/aosp-mirror-neo/platform_prebuilts_build-tools/9b6c8c6a2f582a9d7817fd8275c8014959c60cc4/linux-x86
mkdir -p "$tools/bin" "$tools/lib64"
for rel in bin/ckati lib64/libc++.so lib64/libjemalloc5.so; do
  curl -fsS --proto '=https' --max-filesize 2097152 "$url/$rel" -o "$tools/$rel"
done
curl -fsS --proto '=https' --max-filesize 1048576 \
  https://raw.githubusercontent.com/LineageOS/android_build/90d006387398ae6899145e6531a304500cfa0f70/core/Makefile \
  -o "$w/Makefile"
for source in crdroid lineage pixelos; do
  python3 -m tools.strict_avb_source --source "$source" --repo "$w/cache-$source" \
    --output "$w/checked-$source" --ckati "$tools/bin/ckati" --core-makefile "$w/Makefile"
done
```

Для crDroid и LineageOS проверены ревизии из таблицы выше. Для PixelOS
использована [82275f0](https://github.com/PixelOS-Devices/android_device_xiaomi_peridot/blob/82275f0d5880e1cad8aab93eed2373347d17e99b/BoardConfig.mk),
чей BoardConfig.mk побайтово совпал с ноябрьской ревизией. При повторении
с локальными репозиториями и с чистой загрузкой Git получены одинаковые
SHA-256 подготовленных файлов.

| Источник | SHA-256 после изменения |
| --- | --- |
| crDroid и LineageOS | `46e428e4712068dc87471afe64bba8d97e9223e595a154488774274c327b69ca` |
| PixelOS | `4cd726fc93a7561ab1a54a4226c22770de4408a77b22657f691d1dc14ab7f624` |

У всех трёх файлов [отдельная проверка BoardConfig](../tools/recovery_source.py)
перестала сообщать о тестовом пути и флагах отключения AVB. GNU Make и
ckati проверили секцию AVB и добавленные условия. На каждом исходнике
оба инструмента приняли один допустимый набор переменных с пустыми
временными файлами и отклонили 18 недопустимых наборов.

В режиме `--core-makefile` дополнительно проверены список A/B из исходника
и разворачивание правил с именами образов в качестве заглушек при
`TARGET_OTA_ALLOW_NON_AB := false`. Получены три ожидаемые цепочки,
шесть прямых дескрипторов и четыре раздела в vbmeta_system. Совпали
пути к ключам, аргументы подписи дочерних узлов и три значения отката
на тестовой метке 1793491200. Отклонены ещё три случая с повторным
добавлением раздела в группу, ключом для уже охваченного раздела и
неожиданным заданием корневого индекса. В штатном примере отдельный
индекс для корневой vbmeta в BoardConfig не задаётся.

Реальная сборка Kati/Soong не проводилась. Необходимы повторная проверка
окончательных переменных, `META/misc_info.txt`, подписей образов,
аппаратных хешей и цепочки после сборки. В Android 17 дополнительные
[аргументы подписи](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/tools/releasetools/sign_target_files_apks.py#L101-L112)
добавляются к уже имеющимся. Поэтому запрет отключения проверок внесён
на уровне исходного BoardConfig. [Правила сборки](https://github.com/LineageOS/android_build/blob/90d006387398ae6899145e6531a304500cfa0f70/core/Makefile#L5174-L5193)
могут добавлять свои флаги после чтения файла.

Для загрузки требуется доверенный загрузчиком
[корневой ключ AVB](https://github.com/LineageOS/android_external_avb/blob/01ecfc9c3df4fbe3e785185742f3313252e70a18/README.md#L688-L698).
Поддержка пользовательского корня доверия на POCO F6 не подтверждена.
Изменение BoardConfig не даёт разрешения на изменение состояния загрузчика,
замену подписанных аппаратных разделов или установку порта.

## Заводские образы и различия SKU

[Снимок независимого каталога XiaomiFirmwareUpdater](https://github.com/XiaomiFirmwareUpdater/miui-updates-tracker/blob/70dbf10e0a99dd00ab7621ff8263fda0ad36f87d/data/latest.yml#L19561-L19700)
содержит Android 17 для Redmi Turbo 3 China `OS4.0.3.0.XNPCNXM` от
7 декабря. Для Global и EEA у POCO F6 указаны Android 16
`OS3.0.306.0.WNPMIXM` и `OS3.0.306.0.WNPEUXM` от 9 декабря. Для
индийской версии — Android 16 `OS3.0.303.0.WNPINXM` от 12 августа.
Версии отражают содержимое этого снимка стороннего трекера.

В каталоге указаны округлённые размеры и MD5. Этого недостаточно для
закрепления и аутентификации входного материала. Китайская прошивка
не выбрана аппаратной основой POCO F6. Общий код peridot не подтверждает
совпадение региональной конфигурации, модема и доверенных ключей. Вариант
с vendor Android 16 требует отдельного анализа уровней FCM, VINTF, ядра,
зависимостей framework, SELinux и fstab на конкретном образе нужного региона.
См. [различия моделей и аппаратных подсистем](PERIDOT_DEVICES.md).

В этом сравнении использованы сведения из открытых первоисточников.
Сторонние скрипты, образы, ключи и файлы сборки в репозиторий не добавлялись.
