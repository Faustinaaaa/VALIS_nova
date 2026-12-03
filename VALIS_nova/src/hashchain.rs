//! 原文 Poseidon 哈希链。普通计算与电路共用 Nova 的参数和 sponge 模式。
use crate::circuit::{scalar, Num, F};
use ff::{Field, PrimeField};
use generic_array::typenum::U5;
use nova_snark::frontend::{
    gadgets::poseidon::{
        Elt, IOPattern, PoseidonConstants, Simplex, Sponge, SpongeAPI, SpongeCircuit, SpongeOp,
        SpongeTrait, Strength,
    },
    ConstraintSystem, SynthesisError,
};
use std::sync::OnceLock;

// 应用域标记：字节链与最终长度绑定使用不同域，避免混淆。
const INIT_DOMAIN: u64 = 0x56414c495303;
const BYTE_DOMAIN: u64 = 0x56414c495301;
const FINAL_DOMAIN: u64 = 0x56414c495302;
fn constants() -> &'static PoseidonConstants<F, U5> {
    static CONSTANTS: OnceLock<PoseidonConstants<F, U5>> = OnceLock::new();
    CONSTANTS.get_or_init(|| Sponge::<F, U5>::api_constants(Strength::Standard))
}

// 新文公开，不需要盐；使用独立域标记区分原文链。
const TARGET_BYTE_DOMAIN: u64 = 0x56414c495304;
const TARGET_FINAL_DOMAIN: u64 = 0x56414c495305;
pub(crate) fn target_commitment(bytes: &[u8]) -> F {
    let state = packed_native(bytes, F::ZERO, TARGET_BYTE_DOMAIN);
    target_finish(state, bytes.len())
}
pub(crate) fn target_finish(state: F, len: usize) -> F {
    hash(TARGET_FINAL_DOMAIN, state, scalar(len))
}
fn pattern() -> IOPattern {
    IOPattern(vec![SpongeOp::Absorb(3), SpongeOp::Squeeze(1)])
}

// 脚本每块固定编码：类型+3*长度，以及八组各16字节的小端打包值。
// 128位打包小于域模数，结合字节范围约束，不会丢失字节信息。
const SCRIPT_DOMAINS: [u64; 9] = [
    0x56414c495306,
    0x56414c495307,
    0x56414c495308,
    0x56414c49530a,
    0x56414c49530b,
    0x56414c49530c,
    0x56414c49530d,
    0x56414c49530e,
    0x56414c49530f,
];
pub(crate) fn script_finish(state: F, steps: usize) -> F {
    hash(0x56414c495309, state, scalar(steps))
}
fn script_weights() -> Vec<Vec<F>> {
    let mut weights = vec![vec![F::ZERO; 2 + crate::circuit::BLOCK]; SCRIPT_DOMAINS.len()];
    weights[0][0] = F::ONE;
    weights[0][1] = F::from(3);
    for part in 0..crate::circuit::BLOCK / 16 {
        let mut weight = F::ONE;
        for slot in 0..16 {
            weights[part + 1][2 + part * 16 + slot] = weight;
            weight *= F::from(256);
        }
    }
    weights
}
pub(crate) fn script_commitment(tape: &[crate::myers::Edit]) -> F {
    let weights = script_weights();
    let mut state = F::ZERO;
    for edit in tape {
        let row = crate::circuit::encode_edit(edit);
        for (domain, weights) in SCRIPT_DOMAINS.iter().zip(&weights) {
            let item = row.iter().zip(weights).map(|(v, w)| *v * w).sum();
            state = hash(*domain, state, item);
        }
    }
    script_finish(state, tape.len())
}
pub(crate) fn script_absorb<CS: ConstraintSystem<F>>(
    mut cs: CS,
    state: &Num,
    row: &[Num],
    one: &Num,
) -> Result<Num, SynthesisError> {
    let mut state = state.clone();
    for (part, weights) in script_weights().iter().enumerate() {
        let packed = Num::alloc(cs.namespace(|| format!("packed {part}")), || {
            row.iter().zip(weights).try_fold(F::ZERO, |acc, (v, w)| {
                Ok(acc + v.get_value().ok_or(SynthesisError::AssignmentMissing)? * w)
            })
        })?;
        cs.enforce(
            || format!("packing {part}"),
            |lc| {
                row.iter()
                    .zip(weights)
                    .fold(lc, |lc, (v, w)| lc + (*w, v.get_variable()))
            },
            |lc| lc + CS::one(),
            |lc| lc + packed.get_variable(),
        );
        state = hash_if(
            SCRIPT_DOMAINS[part],
            cs.namespace(|| format!("hash {part}")),
            &state,
            &packed,
            one,
        )?;
    }
    Ok(state)
}
fn hash(domain: u64, state: F, item: F) -> F {
    let mut sponge = Sponge::new_with_constants(constants(), Simplex);
    let acc = &mut ();
    sponge.start(pattern(), None, acc);
    SpongeAPI::absorb(&mut sponge, 3, &[F::from(domain), state, item], acc);
    let output = SpongeAPI::squeeze(&mut sponge, 1, acc);
    sponge.finish(acc).expect("fixed Poseidon IO pattern");
    output[0]
}
pub(crate) fn finish(state: F, len: usize) -> F {
    hash(FINAL_DOMAIN, state, scalar(len))
}
pub(crate) fn commitment(bytes: &[u8], salt: F) -> F {
    let state = packed_native(bytes, hash(INIT_DOMAIN, F::ZERO, salt), BYTE_DOMAIN);
    finish(state, bytes.len())
}

// 每组 16 字节，小端打包，末组补零；最终长度区分末尾零和填充。
pub(crate) const GROUP: usize = 16;
fn packed_native(bytes: &[u8], mut state: F, domain: u64) -> F {
    for group in bytes.chunks(GROUP) {
        let mut packed = F::ZERO;
        let mut weight = F::ONE;
        for byte in group {
            packed += F::from(*byte as u64) * weight;
            weight *= F::from(256);
        }
        state = hash(domain, state, packed);
    }
    state
}

/// 本步最多消费 BLOCK 字节，每 16 个槽位至多产生一组完整数据。
/// pending/count 跨步骤传递，最后一步对非空尾组补零哈希并清空状态。
pub(crate) fn packed_stream<CS: ConstraintSystem<F>>(
    mut cs: CS,
    mut chain: Num,
    mut pending: Num,
    mut count: Num,
    bytes: &[Num],
    enabled: &[Num],
    last: &Num,
    target: bool,
) -> Result<(Num, Num, Num), SynthesisError> {
    use crate::gadgets::{selectors, sum};
    let domain = if target {
        TARGET_BYTE_DOMAIN
    } else {
        BYTE_DOMAIN
    };
    let mut group_values = Vec::new();
    let mut flags = Vec::new();
    // 每 16 个输入槽至多形成一个完整组，固定生成一个 Poseidon。
    for (block, (byte_chunk, enabled_chunk)) in
        bytes.chunks(GROUP).zip(enabled.chunks(GROUP)).enumerate()
    {
        let mut flushed = Vec::new();
        let mut full_flags = Vec::new();
        for (i, (byte, active)) in byte_chunk.iter().zip(enabled_chunk).enumerate() {
            let mut sc = cs.namespace(|| format!("group {block} byte {i}"));
            let bits = selectors(sc.namespace(|| "position"), &count, active, GROUP)?;
            let weight = Num::alloc(sc.namespace(|| "weight"), || {
                let mut result = F::ZERO;
                let mut w = F::ONE;
                for bit in &bits {
                    result += bit.get_value().ok_or(SynthesisError::AssignmentMissing)? * w;
                    w *= F::from(256);
                }
                Ok(result)
            })?;
            sc.enforce(
                || "weight relation",
                |lc| {
                    let mut out = lc;
                    let mut w = F::ONE;
                    for bit in &bits {
                        out = out + (w, bit.get_variable());
                        w *= F::from(256);
                    }
                    out
                },
                |lc| lc + CS::one(),
                |lc| lc + weight.get_variable(),
            );
            let part = byte.mul(sc.namespace(|| "weighted byte"), &weight)?;
            let candidate = sum(sc.namespace(|| "accumulate"), &[pending.clone(), part], 0)?;
            let full = bits[GROUP - 1].clone();
            let emitted = candidate.mul(sc.namespace(|| "emit"), &full)?;
            let next_pending = Num::alloc(sc.namespace(|| "remaining"), || {
                Ok(candidate
                    .get_value()
                    .ok_or(SynthesisError::AssignmentMissing)?
                    - emitted
                        .get_value()
                        .ok_or(SynthesisError::AssignmentMissing)?)
            })?;
            sc.enforce(
                || "remaining relation",
                |lc| lc + candidate.get_variable() - emitted.get_variable(),
                |lc| lc + CS::one(),
                |lc| lc + next_pending.get_variable(),
            );
            let next_count = Num::alloc(sc.namespace(|| "next count"), || {
                Ok(count.get_value().ok_or(SynthesisError::AssignmentMissing)?
                    + active
                        .get_value()
                        .ok_or(SynthesisError::AssignmentMissing)?
                    - F::from(GROUP as u64)
                        * full.get_value().ok_or(SynthesisError::AssignmentMissing)?)
            })?;
            sc.enforce(
                || "count relation",
                |lc| {
                    lc + count.get_variable() + active.get_variable()
                        - (F::from(GROUP as u64), full.get_variable())
                },
                |lc| lc + CS::one(),
                |lc| lc + next_count.get_variable(),
            );
            pending = next_pending;
            count = next_count;
            flushed.push(emitted);
            full_flags.push(full);
        }
        group_values.push(sum(
            cs.namespace(|| format!("complete group {block}")),
            &flushed,
            0,
        )?);
        flags.push(sum(
            cs.namespace(|| format!("complete flag {block}")),
            &full_flags,
            0,
        )?);
    }
    for (i, (value, flag)) in group_values.iter().zip(&flags).enumerate() {
        chain = hash_if(
            domain,
            cs.namespace(|| format!("complete hash {i}")),
            &chain,
            value,
            flag,
        )?;
    }
    let one = sum(cs.namespace(|| "one"), &[], 1)?;
    let positions = selectors(cs.namespace(|| "tail count"), &count, &one, GROUP)?;
    let nonempty = sum(cs.namespace(|| "nonempty"), &positions[1..], 0)?;
    let flush = nonempty.mul(cs.namespace(|| "last tail"), last)?;
    chain = hash_if(
        domain,
        cs.namespace(|| "tail hash"),
        &chain,
        &pending,
        &flush,
    )?;
    let cleared = pending.mul(cs.namespace(|| "cleared pending"), &flush)?;
    let cleared_count = count.mul(cs.namespace(|| "cleared count"), &flush)?;
    let next_pending = Num::alloc(cs.namespace(|| "tail pending"), || {
        Ok(pending
            .get_value()
            .ok_or(SynthesisError::AssignmentMissing)?
            - cleared
                .get_value()
                .ok_or(SynthesisError::AssignmentMissing)?)
    })?;
    cs.enforce(
        || "tail pending relation",
        |lc| lc + pending.get_variable() - cleared.get_variable(),
        |lc| lc + CS::one(),
        |lc| lc + next_pending.get_variable(),
    );
    let next_count = Num::alloc(cs.namespace(|| "tail count value"), || {
        Ok(count.get_value().ok_or(SynthesisError::AssignmentMissing)?
            - cleared_count
                .get_value()
                .ok_or(SynthesisError::AssignmentMissing)?)
    })?;
    cs.enforce(
        || "tail count relation",
        |lc| lc + count.get_variable() - cleared_count.get_variable(),
        |lc| lc + CS::one(),
        |lc| lc + next_count.get_variable(),
    );
    Ok((chain, next_pending, next_count))
}
/// 固定计算候选哈希，再用 enabled 选择是否更新；不按操作改变约束形状。
fn hash_if<CS: ConstraintSystem<F>>(
    domain: u64,
    mut cs: CS,
    state: &Num,
    byte: &Num,
    enabled: &Num,
) -> Result<Num, SynthesisError> {
    let output = {
        let mut cs = cs.namespace(|| "poseidon");
        let mut sponge = SpongeCircuit::new_with_constants(constants(), Simplex);
        sponge.start(pattern(), None, &mut cs);
        SpongeAPI::absorb(
            &mut sponge,
            3,
            &[
                Elt::num_from_fr::<CS>(F::from(domain)),
                Elt::Allocated(state.clone()),
                Elt::Allocated(byte.clone()),
            ],
            &mut cs,
        );
        let output = SpongeAPI::squeeze(&mut sponge, 1, &mut cs);
        sponge.finish(&mut cs).expect("fixed Poseidon IO pattern");
        output
    };
    let candidate = Elt::ensure_allocated(&output[0], &mut cs.namespace(|| "hash"))?;
    let next = Num::alloc(cs.namespace(|| "next hash"), || {
        let get = |n: &Num| n.get_value().ok_or(SynthesisError::AssignmentMissing);
        Ok(get(state)? + get(enabled)? * (get(&candidate)? - get(state)?))
    })?;
    cs.enforce(
        || "select hash",
        |lc| lc + enabled.get_variable(),
        |lc| lc + candidate.get_variable() - state.get_variable(),
        |lc| lc + next.get_variable() - state.get_variable(),
    );
    Ok(next)
}
/// 固定 64 位小写十六进制；按 F::to_repr 的小端字节顺序编码。
pub(crate) fn encode(value: F) -> String {
    value
        .to_repr()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
/// 仅检查编码和域元素规范性，不检查承诺是否匹配 witness。
pub(crate) fn decode(text: &str) -> Result<F, String> {
    let mut repr = <F as PrimeField>::Repr::default();
    if text.len() != repr.as_ref().len() * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("field encoding must be canonical lowercase 64-digit hex".into());
    }
    for (i, byte) in repr.as_mut().iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Option::<F>::from(F::from_repr(repr))
        .ok_or("field encoding is not a canonical field element".into())
}

/// 仅首步启用：H(INIT_DOMAIN, 0, private_salt)，其它步骤沿用上步的链。
pub(crate) fn initialize_if<CS: ConstraintSystem<F>>(
    cs: CS,
    state: &Num,
    salt: &Num,
    first: &Num,
) -> Result<Num, SynthesisError> {
    hash_if(INIT_DOMAIN, cs, state, salt, first)
}

/// 从系统安全随机源采样规范域元素，失败时不退回固定盐。
pub(crate) fn random_salt() -> Result<F, rand_core::Error> {
    use rand_core::RngCore;
    loop {
        let mut repr = <F as PrimeField>::Repr::default();
        rand_core::OsRng.try_fill_bytes(repr.as_mut())?;
        if let Some(salt) = Option::<F>::from(F::from_repr(repr)) {
            return Ok(salt);
        }
    }
}
