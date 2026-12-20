# Выбор донора Nothing OS 5.0 для peridot

## Решение от 20 декабря 2026 года

Первый кандидат для проверки на POCO F6 — **Asteroids C5.0-261209-1815**
от Nothing Phone (3a) и (3a) Pro. В [оригинальной инкрементальной OTA][delta]
проверены API 37, уровень исправлений 2026-12-01, подписи ZIP и обоих
подписанных участков payload. Уровень исправлений выше, чем у
[marble B006.7](SOURCES.md) с датой 2026-09-01, crDroid с 2026-11-01
и [контрольного Neoteric 120951](PERIDOT_STORAGE.md) с 2026-11-05.
У сборки есть независимые от нашего запуска контрольные суммы трёх нужных
разделов. Это даёт возможность проверять восстановленные байты без доверия
к самому распаковщику. Декабрьская дата донора не устанавливает уровень
исправлений всего порта, в частности ядра и vendor peridot.

Донор предоставляет только `system`, `system_ext` и `product`.
У Asteroids и peridot различаются аппаратные платформы. Все загрузочные
разделы, ядро, модули, HAL, vendor, odm, прошивки контроллеров и модем
остаются от peridot. Цепочка AVB готового устройства потребует своей
проверки. Установка OTA Nothing на POCO F6 исключена.

## Источники и альтернативы

Проверены [каталог Nothing Archive от 18 декабря][index] и
[снимок метаданных Google OTA, собранных mouseos][ota]. Ни один из этих
каталогов не является удостоверяющим центром производителя. В таблице даты
относятся к полю securityPatch, а не к имени файла. Для альтернатив кроме
Asteroids прочитаны только записи каталога. Подписи их ZIP здесь не проверялись.

| Модель | Последний найденный в выборке выпуск | SDK | SPL | Решение |
| --- | --- | ---: | --- | --- |
| [Phone (2) · Pong][pong] | B4.1-261014-1615 | 36 | 2026-10-01 | Не подходит для Android 17 |
| [Phone (2a) · Pacman][pacman] | C5.0-261203-1127 | 37 | 2026-11-01 | Уровень исправлений ниже контрольного Neoteric |
| [Phone (3) · Metroid][metroid] | C5.0-261127-1550 | 37 | 2026-12-01 | Резервный вариант, дельта от 260924-2115, 598 692 446 байт |
| [Phone (3a) и (3a) Pro · Asteroids][asteroids] | C5.0-261209-1815 | 37 | 2026-12-01 | Проверены подписи обеих OTA и хеши разделов |
| [Phone (4a) · Frogger][frogger] | C5.0-261209-1814 | 37 | 2026-12-01 | Резервный вариант, дельта 336 552 133 байта |
| [Phone (4a) Pro · FroggerPro][froggerpro] | C5.0-261207-1917 | 37 | 2026-12-01 | Резервный вариант, дельта 403 234 929 байт |

У всех четырёх кандидатов с декабрьским SPL в выбранных записях есть зависимость
от предыдущей сборки. Родство SoC само по себе не подтверждает совместимость
интерфейсов. При смене кандидата потребуются независимые проверки политик,
клиентов Binder, загрузки APEX, настроек телефонии, системных подписей и RRO.

## Фактические проверки OTA

Ссылки на Google получены из [индекса Asteroids][index]. Сетевой доступ
из локального окружения к этому серверу был ограничен. [Первая проверка
Actions][first] завершилась без результатов для обеих OTA. После разрешения
перенаправлений только по HTTPS [повторная проверка][retry] позволила
прочитать пакеты. В журнал не выводятся временные ссылки CDN.

| Пакет | Размер, байт | SHA-256 ZIP | Идентификатор на android.googleapis.com |
| --- | ---: | --- | --- |
| [Полная OTA 2611061007][full] | 5 426 301 170 | `8d5aac52d890f6b1c34332c28b39dda083a6d2c382edf0f96bc5d9deee458f8f` | `0a761e3e7886d850d68993c8db576366ec4b05e9` |
| [Дельта до 2612091815][delta] | 337 734 653 | `38e2db4922fbb67cb0d53b752f2d06d1202c6e8cf4acca605ebb344cd9b5e0c6` | `58fd000f2b9c3c438daf88cfbd7ed4cf2f1c4289` |

Для обоих ZIP [проверены](../tools/nothing_ota.py) подписи архива,
метаданных payload и тела payload одним и тем же открытым ключом OTA.
Обе сборки используют A/B и SDK 37. У ноябрьской 2611061007 подтверждены
SPL 2026-11-01 и `post-timestamp=1793930849`. Во всех трёх нужных разделах
отсутствует `old_partition_info`. Значение `matches_december=false` в
ноябрьском отчёте ожидаемо, поскольку хеши двух версий различаются.

В [записи checkin][asteroids] источником обновления указан 2611061007.
Размер дельты, `post-timestamp=1796811304`, `pre-device=Asteroids`, SDK и
SPL совпадают с полученной OTA. Это A/B-обновление со старыми данными
для каждого из трёх разделов. Распаковка инкрементального payload как
полной OTA дала бы неверный результат.

## Контроль восстановленных образов

[Ноябрьская ведомость][novmanifest] `Asteroids_C5.0-261106-1007-hash.sha256`
содержит 3 870 байт, SHA-256
`39c69773875c3153bd80ca3d3eb833d4c892221d9015e0b4c42a44961e077be0`.
Её три записи сверены с полями `new_partition_info` подписанного
манифеста полной OTA 2611061007. Эти данные позволяют проверить исходные
байты при самостоятельном применении дельты. Повторный [прогон с
фиксированным ключом и двумя SHA-256 ZIP](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50596580720/job/156121904346)
сверил `pre-build-incremental`, размеры и хеши всех трёх
`old_partition_info` декабрьской дельты с ноябрьской OTA.

| Раздел | Байт в ноябрьском манифесте | SHA-256 исходного образа |
| --- | ---: | --- |
| system | 1 343 897 600 | `0f492eada6bb64c4ef674d9c92b582da458303d9cbffdf2e1e26ce5fe5a052d6` |
| system_ext | 813 568 000 | `18e5eb0b77de701d456a5824862d8cc178015236207ebcc14e648d13146890c0` |
| product | 2 811 981 824 | `c53deb9166989743e62ad59e29f64bc15206131d62fa5e5c5ebaa57f2514f082` |

В [декабрьском выпуске Nothing Archive][archive] файл
`Asteroids_C5.0-261209-1815-hash.sha256` имеет размер 3 870 байт и SHA-256
`ce5dea13ad54f896df44369c6c7019b0f5a9b25652f232a02bb6dcadf96a59b8`.
Его хеш проверен по [метаданным GitHub][manifest]. Все три приведённые
записи совпали с хешами целевых разделов из подписанного манифеста дельты.
При использовании копий сообщества каждое извлечение всё равно требует
проверки размера и SHA-256 полученного образа.

| Раздел | Байт по манифесту | SHA-256 целевого образа |
| --- | ---: | --- |
| system | 1 343 934 464 | `0a82531958cbec72fd90f007908ff12a44f059ef213edb58e3fc8eba6bb804e8` |
| system_ext | 837 976 064 | `757479a93c5e5acfb230084b470550e00252b8e44937023230dc4b07cef0f45e` |
| product | 2 782 552 064 | `85b819392d6dbe51f3b46941cf2a8cd12a76de75a009f00ee0c4a9637ad0c88c` |

Всего 4 964 462 592 байта. Из [лимита группы peridot](PERIDOT_STORAGE.md)
остаётся 4 158 148 608 байт **до** вычета vendor, odm и двух DLKM.
Сюда не входят изменения размеров при сборке, выравнивание и снимки COW.
Оценку свободного места для marble нельзя переносить на Asteroids.

Для [архивирования этих файлов][packing] использован [код проекта][pack-src]
с именами файлов без каталогов. [Параметры упаковки][split-src] задают
окно Zstandard до 128 МиБ и размер части 1 950 МиБ. [Список разделов][models]
включает четыре посторонних для порта раздела. Подготовка в
[tools/asteroids.py](../tools/asteroids.py) допускает только три выбранных
образа на выходе. Томам `Asteroids_C5.0-261209-1815-image-logical.tar.zst`
соответствуют следующие [параметры GitHub][assets].

| Том | Размер в байтах | SHA-256 тома |
| --- | ---: | --- |
| 001 | 2 044 723 200 | `a18b1573ac84e713fc2c024d2477c25702dcf5cd9ea64f317734b41a4f9ff810` |
| 002 | 2 044 723 200 | `4272ffe19dbfd0727ee00a36d05abe2ca21b98f37db171edc21f6e4f7b4acba5` |
| 003 | 1 322 872 876 | `7ff4aa48c20b7cb8f801e048dcc75b5f456b04be7031bdcb45a49d64036b8aa4` |

## Доверие к подписи

Хеш SHA-256 открытого ключа OTA в представлении DER SubjectPublicKeyInfo
равен `e637a193ea08b5f4c55238c1db14d82fd86b259f0b6c3f7452c83912183023b8`.
Для независимой сверки прочитаны только публичные `otacerts.zip` из
четырёх более ранних снимков [Asteroids][oldast], [Pong][oldpong],
[Pacman][oldpac] и [Spacewar][oldspace]. Во всех случаях архив из
1 071 байта имел SHA-256
`ea8938844779abbd5accfc831703434d721f9e6d060eefc6583f4407495861a0`.
Внутри найден один сертификат `releasekey.x509.pem` с SHA-256 DER
`9c1a9271d15ca26243712f9e39cdbd3f89515cb9d3a81e539eaf4f3cfba4f06e`.
Хеш SPKI из каждого сертификата совпадает с ключом декабрьской OTA.
Для повторной проверки локальной копии публичного сертификата достаточно
OpenSSL.

```sh
openssl x509 -in releasekey.x509.pem -noout -fingerprint -sha256
openssl x509 -in releasekey.x509.pem -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
```

Это свидетельство преемственности ключа. Публичные снимки не заверены
производителем, а сертификат в самой OTA не является независимым корнем
доверия. Ключ подписи пакета также не подтверждает ключи APK или AVB.
Флаги подтверждения издателя и допуска установки остаются ложными.
Код и образы из сторонних архивов в этот репозиторий не добавлялись.

[index]: https://github.com/spike0en/nothing_archive/blob/2d3ec74ae05de03541a5accc128586eff5df60ce/website/docs/firmware.md#L243-L250
[ota]: https://github.com/mouseos/ota-archive/tree/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing
[pong]: https://github.com/mouseos/ota-archive/blob/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing/pong/index.json
[pacman]: https://github.com/mouseos/ota-archive/blob/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing/pacman/index.json
[metroid]: https://github.com/mouseos/ota-archive/blob/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing/metroid/index.json
[asteroids]: https://github.com/mouseos/ota-archive/blob/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing/asteroids/firmware/f437a144a6083d45.json
[frogger]: https://github.com/mouseos/ota-archive/blob/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing/frogger/index.json
[froggerpro]: https://github.com/mouseos/ota-archive/blob/c16c6fc7619727382826cdb214e9edb94a396217/OTA/Google/nothing/froggerpro/index.json
[first]: https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595163350
[retry]: https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595242601
[delta]: https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595242601/job/156117720035
[archive]: https://github.com/spike0en/nothing_archive/releases/tag/Asteroids_C5.0-261209-1815
[manifest]: https://api.github.com/repos/spike0en/nothing_archive/releases/assets/884616491
[oldast]: https://github.com/leddaz-dump-stash/nothing_asteroids_dump/blob/6c10386180c83031c983f569c3c956ebfe8a9c27/system/etc/security/otacerts.zip
[oldpong]: https://github.com/RandomPush/nothing_pong_dump/blob/7827e533317925334e920006b06f2b865dd91654/system/system/etc/security/otacerts.zip
[oldpac]: https://github.com/RandomPush/nothing_pacman_dump/blob/084b0d9eab7eb3f4b391d2bb0a23856434d6b944/system/system/etc/security/otacerts.zip
[oldspace]: https://github.com/zlewdumps/nothing_spacewar_dump/blob/a83b292197c1fc8cfd5679b04ce74465b528e0e3/system/system/etc/security/otacerts.zip
[full]: https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50595242601/job/156117720079
[novmanifest]: https://api.github.com/repos/spike0en/nothing_archive/releases/assets/739497163
[assets]: https://api.github.com/repos/spike0en/nothing_archive/releases/483053042
[packing]: https://github.com/spike0en/nothing_archive/actions/runs/49520167213
[pack-src]: https://github.com/spike0en/nothing_archive/blob/84f08b98868285e9288b9f2a8ce79190c90a31f6/tools/ota_extractor/src/pack.rs#L206-L245
[split-src]: https://github.com/spike0en/nothing_archive/blob/84f08b98868285e9288b9f2a8ce79190c90a31f6/scripts/dump.sh#L252-L288
[models]: https://github.com/spike0en/nothing_archive/blob/84f08b98868285e9288b9f2a8ce79190c90a31f6/scripts/devices.json
