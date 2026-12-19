# OrangeFox installation target

Target: POCO F6 (peridot), an A/B full OTA ZIP suitable for a compatible OrangeFox build. This repository does not publish proprietary ROM data, installer ZIPs or unverified images.

The workflow uses the exact verified original crDroid 13.1 full OTA as reference and verified donor super metadata. It checks the original payload metadata and file SHA-256 properties and the streaming ZIP offsets. It derives the intended dynamic partition size plan from the real peridot OTA manifest, retaining all hardware partitions from the peridot base. The three donor framework partitions are candidates, not approved images. A successful report cannot establish OrangeFox runtime acceptance or bootability.

[Stage 9](STAGE_9.md) resolved the stage 6 host compiler mismatch.
The full unadapted hybrid still fails policy compilation. No permissive policy
or signature bypass is permitted.

Before generating any recovery package:
- Identify the installed OS, exact OrangeFox peridot version and slot/snapshot state using read-only diagnostics. The crDroid OTA is a reference. The two Neoteric packages and the two OrangeFox archives are tracked separately in the [storage](PERIDOT_STORAGE.md) and [recovery](KYNE_AUDIT.md) audits.
- Resolve HAL/client and split-policy compatibility, confirm kernel and device-specific firmware.
- Ensure AVB and OTA signing are correct for the supported device and recovery; do not copy donor boot, firmware, AVB chain or raw super.
- Review actual security patch level and rollback constraints. Do not falsify patch-level metadata.
- Generate from correct target-files with Android release tools, not by inserting donor images into an existing signed OTA ZIP.
- Verify payload, partition group/snapshot capacity, installation checks, and recovery acceptance before any on-device trial; provide a fallback backup/recovery plan.

References:
- https://source.android.com/docs/core/ota/ab/ab_implement
- https://android.googlesource.com/platform/build/+/5e08b04d6f/tools/releasetools/ota_utils.py
- https://android.googlesource.com/platform/system/update_engine/+/refs/heads/main/payload_generator/payload_properties.cc

## Local manifest comparison

For an independently generated, private full OTA, run the existing check with
the pinned stage 3 report and the expected digest of the candidate.

```sh
python3 -m tools.recovery_preflight base.zip super-compatibility.json --out output \
  --candidate local.zip --candidate-sha256 "$EXPECTED_SHA256"
```

This checks SDK 37, exact device name, declared patch date, partition set,
sizes and SHA-256 values in the manifest. It requires the reference dynamic
group membership and limits. The reported `remaining_group_bytes` excludes
snapshot overhead. Only the three framework candidates
can change without separate AVB review of vbmeta and vbmeta_system.
For a supplied candidate, the check also reconstructs each protected partition
in a private temporary directory and compares its digest and size to the
pinned reference. Unsupported payload operations abort the check. The
`verified_protected_partitions` list excludes the framework and the two
AVB review exceptions. The separate candidate signature checks are described below.
Use `--verify-control` to exercise the same logic against the unmodified OTA. Never change declared dates to conceal an older framework.

[Run 50547806004](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547806004)
reconstructed all 33 protected partitions from the original 38-partition
crDroid payload. These include boot, init_boot, vendor_boot, dtbo, recovery,
system_dlkm, vendor_dlkm, modem, vendor and odm. No candidate OTA was tested.

## Проверки на реальных образах Android 17

[Подписи контрольной OTA](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550717397)
проверены OpenSSL и Android 17 avbtool. Совпадают подписи ZIP, метаданных
и тела payload, ключи дочерних записей и дескрипторы AVB. **В корневом
vbmeta стоят флаги 3**. Они отключают проверку и дерево целостности.
Перенос такого vbmeta исключён. Успех задания означает, что оно проверило
математическую согласованность подписей. Доверие загрузчика и recovery
к этим ключам не установлено.

| Подписанный узел | Индекс отката | Позиция в цепочке | Покрытие |
| --- | ---: | ---: | --- |
| vbmeta | 0 | 0 | dtbo, init_boot, vendor_boot, odm, vendor, vendor_dlkm и три дочерних узла |
| recovery | 1793491200 | 1 | recovery |
| vbmeta_system | 1793491200 | 2 | product, system, system_dlkm, system_ext |
| boot | 1793491200 | 3 | boot |

Все четыре узла имеют алгоритм SHA256_RSA2048. Позиции для дочерних
разделов прочитаны из дескрипторов родителя. Отдельно проверяйте аппаратные
индексы отката и доверенные отпечатки перед разработкой выпуска.
Проверка локального кандидата требует OpenSSL 3 и Android avbtool в PATH.
Она восстанавливает образы во временной директории, проверяет подписи,
отсутствие флагов отключения, покрытие разделов, позиции и минимальные
индексы отката из контрольного прогона. Это минимальная граница для crDroid.
Более новая исходная система может требовать других значений.
Доступные команды проверки не выдают разрешения на установку.

[Проверка файловых систем и postinstall](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550717307)
подтвердила ext4 на семи логических разделах crDroid. Обе программы
postinstall присутствуют. У донора system в EROFS, исходный параметр
FILESYSTEM_TYPE_system из crDroid для него неверен. В архиве обе программы
отмечены как необязательные. Точную реакцию update_engine на ошибку
монтирования предстоит проверить. Инструмент ниже заново определяет
тип ФС по образу, сверяет с fstab, проверяет оба пути и сохраняет исходные
флаги optional. Он создаёт отдельный текстовый файл. Для итоговых
target-files его потребуется сверить с заново собранными разделами.

```sh
python3 -m tools.postinstall "$BASE_ZIP" "$DONOR_ZIP" --output /private/work/postinstall_config.txt
```

[Прогон 50551293289](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50551293289)
подтвердил параметры system EROFS и vendor ext4 и наличие обеих программ.
[Проверка 50551178297](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50551178297)
отдельно показала, что контроль с действительными подписями получает
блокирующее замечание `nonzero_flags_vbmeta` при применении требований порта.

См. [разметку и FBE](PERIDOT_STORAGE.md) и [проверки конкретного recovery](KYNE_AUDIT.md).
