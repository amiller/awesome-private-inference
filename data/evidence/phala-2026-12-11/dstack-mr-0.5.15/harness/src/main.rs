// Expected MRTD/RTMR0-2 for a dstack image and a served vm_config, computed the
// way dstack v0.5.15's verifier does (verifier/src/verification.rs,
// compute_measurement_details): same Machine builder inputs, same kernel
// cmdline (`metadata.cmdline + " initrd=initrd"`), ovmf_variant from vm_config or
// the image name. No VM is started.
// Usage: harness <image_dir> <vm_config.json>
use anyhow::Context;
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
struct ImageMetadata {
    bios: String,
    kernel: String,
    initrd: String,
    cmdline: String,
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let image_dir = args.next().context("usage: harness <image_dir> <vm_config.json>")?;
    let vm_config_path = args.next().context("usage: harness <image_dir> <vm_config.json>")?;
    let vm_config: dstack_types::VmConfig =
        serde_json::from_str(&std::fs::read_to_string(&vm_config_path)?).context("parse vm_config")?;
    let meta: ImageMetadata = serde_json::from_str(&std::fs::read_to_string(
        Path::new(&image_dir).join("metadata.json"),
    )?)
    .context("parse metadata.json")?;
    let firmware = Path::new(&image_dir).join(&meta.bios).display().to_string();
    let kernel = Path::new(&image_dir).join(&meta.kernel).display().to_string();
    let initrd = Path::new(&image_dir).join(&meta.initrd).display().to_string();
    let kernel_cmdline = meta.cmdline + " initrd=initrd";
    let ovmf_variant = vm_config
        .ovmf_variant
        .unwrap_or_else(|| dstack_mr::ovmf_variant_for_image(vm_config.image.as_deref()));

    let m = dstack_mr::Machine::builder()
        .cpu_count(vm_config.cpu_count)
        .memory_size(vm_config.memory_size)
        .firmware(&firmware)
        .kernel(&kernel)
        .initrd(&initrd)
        .kernel_cmdline(&kernel_cmdline)
        .root_verity(true)
        .hotplug_off(vm_config.hotplug_off)
        .maybe_two_pass_add_pages(vm_config.qemu_single_pass_add_pages)
        .maybe_pic(vm_config.pic)
        .maybe_qemu_version(vm_config.qemu_version.clone())
        .maybe_pci_hole64_size(if vm_config.pci_hole64_size > 0 {
            Some(vm_config.pci_hole64_size)
        } else {
            None
        })
        .hugepages(vm_config.hugepages)
        .num_gpus(vm_config.num_gpus)
        .num_nvswitches(vm_config.num_nvswitches)
        .host_share_mode(vm_config.host_share_mode.clone())
        .ovmf_variant(ovmf_variant)
        .build()
        .measure()
        .context("failed to compute measurements")?;
    println!(
        "{}",
        serde_json::json!({
            "mrtd": hex::encode(&m.mrtd),
            "rtmr0": hex::encode(&m.rtmr0),
            "rtmr1": hex::encode(&m.rtmr1),
            "rtmr2": hex::encode(&m.rtmr2),
        })
    );
    Ok(())
}
