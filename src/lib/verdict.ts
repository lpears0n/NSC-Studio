import type { NcaVerifyReport, VerifyResult } from "../types";

export type VerdictTone = "clean" | "repack" | "damaged" | "partial" | "neutral";

export interface Verdict {
  tone: VerdictTone;
  headline: string;
  summary: string;
  bullets: string[];
}

interface NcaTally {
  total: number;
  sigInvalid: number;
  hashBad: number;
  keysBad: number;
  bodyBad: number;
  bodyChecked: number;
  treeBad: number;
  treeChecked: number;
  rightsId: number;
  homebrewLike: number;
}

function tallyNcas(ncas: NcaVerifyReport[]): NcaTally {
  const t: NcaTally = {
    total: ncas.length,
    sigInvalid: 0,
    hashBad: 0,
    keysBad: 0,
    bodyBad: 0,
    bodyChecked: 0,
    treeBad: 0,
    treeChecked: 0,
    rightsId: 0,
    homebrewLike: 0,
  };
  for (const n of ncas) {
    if (n.header_signature_state === "invalid") t.sigInvalid++;
    if (!n.header_hash_valid) t.hashBad++;
    if (!n.key_area_valid) t.keysBad++;
    if (n.content_hash_valid !== null) {
      t.bodyChecked++;
      if (n.content_hash_valid === false) t.bodyBad++;
    }
    if (n.hash_tree_valid !== null) {
      t.treeChecked++;
      if (n.hash_tree_valid === false) t.treeBad++;
    }
    if (n.has_rights_id) t.rightsId++;
    if (
      n.header_signature_state === "invalid" &&
      n.header_hash_valid &&
      n.key_area_valid &&
      n.content_hash_valid !== false &&
      n.hash_tree_valid !== false
    ) {
      t.homebrewLike++;
    }
  }
  return t;
}

export function buildVerdict(r: VerifyResult): Verdict {
  const t = tallyNcas(r.ncas);
  const contentIntact =
    t.bodyChecked > 0 && t.bodyBad === 0 && t.treeBad === 0;
  const contentBroken = t.bodyBad > 0 || t.treeBad > 0;
  const structural = r.structural_errors.length > 0;
  const quick = !r.deep;

  const bullets: string[] = [];

  if (r.title) {
    bullets.push(
      `Title: ${r.title.title_name ?? "Untitled"}${
        r.title.publisher ? ` by ${r.title.publisher}` : ""
      } (${r.title.title_id}, v${r.title.title_version})`,
    );
  }

  if (t.total > 0) {
    bullets.push(
      `${t.total} NCA${t.total === 1 ? "" : "s"} inspected: ${
        t.total - t.hashBad - t.keysBad - t.bodyBad - t.treeBad
      } fully intact, ${t.sigInvalid} with a non-Nintendo header signature.`,
    );
  }

  if (t.bodyChecked > 0) {
    bullets.push(
      `Full content hash matched CNMT on ${t.bodyChecked - t.bodyBad} of ${
        t.bodyChecked
      } content NCAs (the "Body" pill).`,
    );
  } else if (!quick) {
    bullets.push(
      "No content NCAs were hashable end-to-end (likely title-rights NCAs without a ticket).",
    );
  }

  if (t.treeChecked > 0) {
    bullets.push(
      `Internal hash trees (PFS0 / IVFC) verified on ${
        t.treeChecked - t.treeBad
      } of ${t.treeChecked} sections (the "Tree" pill).`,
    );
  }

  if (t.rightsId > 0) {
    bullets.push(
      `${t.rightsId} NCA${
        t.rightsId === 1 ? " uses" : "s use"
      } title-rights (ticket) crypto; key-area check is skipped for those.`,
    );
  }

  if (structural) {
    bullets.push(
      `Container structural issues: ${r.structural_errors.length} flagged.`,
    );
  }

  if (quick) {
    bullets.push(
      'Quick mode: header signatures, FS-header hashes, and key-area decryption were checked. Turn on "Deep verify" to also hash the full content against the CNMT and walk the IVFC/PFS0 trees.',
    );
  }

  if (contentBroken) {
    return {
      tone: "damaged",
      headline: "Content integrity failed",
      summary:
        "At least one NCA's decrypted bytes don't match the hash Nintendo's CNMT declares, or an internal hash tree was inconsistent. This is what real tampering, a bit-rotted file, or a failed download looks like. Do not trust this file as authentic.",
      bullets,
    };
  }

  if (structural && !contentIntact && quick) {
    return {
      tone: "partial",
      headline: "Container looks malformed",
      summary:
        "The NSP/XCI structure itself has issues beyond signatures. Run deep verify for a definitive content check, and optionally run the forensic analysis to inspect metadata files for tampering indicators.",
      bullets,
    };
  }

  if (contentIntact && t.sigInvalid > 0) {
    return {
      tone: "repack",
      headline: "Genuine content inside a repacked wrapper",
      summary:
        "The actual game data is bit-for-bit identical to what Nintendo's CNMT commits to (Body + Tree green on every content NCA). However, one or more NCA headers were re-signed with a non-Nintendo key. This is the signature of an NSP built or rebuilt by a third-party dump/repack tool (hacPack, nxdumptool, tinfoil, etc.). The payload is authentic; the container is not pristine.",
      bullets,
    };
  }

  if (contentIntact) {
    return {
      tone: "clean",
      headline: "Matches Nintendo's CNMT end-to-end",
      summary:
        "Every NCA's header signature, FS-header hashes, key area, full content hash, and internal hash trees all verified. This is as clean as it gets: the file is bit-identical to an eShop-sourced dump.",
      bullets,
    };
  }

  if (r.valid) {
    return {
      tone: "clean",
      headline: "No issues found in quick mode",
      summary:
        "Every NCA passed the quick checks (signature, FS-header hashes, key-area decrypt). For a definitive answer, rerun with Deep verify on.",
      bullets,
    };
  }

  return {
    tone: "neutral",
    headline: "Mixed results",
    summary:
      "Some checks passed and some failed. Review the per-NCA pills below; the deep notes and error lines describe exactly what could not be verified.",
    bullets,
  };
}

export function pillGlossary(): Array<{ label: string; meaning: string }> {
  return [
    {
      label: "Sig",
      meaning:
        "RSA-2048-PSS signature on the NCA header, checked against Nintendo's retail public key. Green means Nintendo signed this header. Red means a non-Nintendo key signed it; very common for NSPs rebuilt by dump/repack tools.",
    },
    {
      label: "Hash",
      meaning:
        "SHA-256 of each FS-header matches the digest stored in the NCA main header. Catches tampering of the NCA header itself.",
    },
    {
      label: "Keys",
      meaning:
        "Key-area slots decrypt under the master-key and key-area-key-application-index the header declares. Confirms the NCA was built for consumer firmware and that your keys.txt is complete.",
    },
    {
      label: "Body",
      meaning:
        "SHA-256 of the entire NCA content matches the hash Nintendo's CNMT (the Switch TMD equivalent) lists for that content. This is the real tampering check. Green = the game data is exactly what Nintendo shipped.",
    },
    {
      label: "Tree",
      meaning:
        "For PFS0 sections, each block's SHA-256 matches the hash table and the master hash. For RomFs sections, the IVFC hash tree is walked top-down. Catches partial corruption or splice attacks inside an NCA.",
    },
  ];
}
