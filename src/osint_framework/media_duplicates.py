"""Offline comparison of supplied images; whole-image hashes, no facial identification."""

from itertools import combinations
from pathlib import Path

from .media import inspect_image

SUFFIXES = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}


def compare_images(directory, *, distance=6):
    root = Path(directory).resolve(strict=True)
    if not root.is_dir() or type(distance) is not int or not 0 <= distance <= 12:
        raise ValueError("Choose an image folder and a hash-distance limit of 0–12")
    paths = []
    for path in root.iterdir():
        if path.suffix.casefold() not in SUFFIXES:
            continue
        if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked images are excluded; supply ordinary local files")
        if path.is_file():
            paths.append(path)
        if len(paths) > 50:
            raise ValueError("Choose at most 50 images in one folder; subfolders are not traversed")
    if not paths or sum(p.stat().st_size for p in paths) > 100_000_000:
        raise ValueError("Choose 1–50 images totaling at most 100 MB")
    items, errors, matches = [], [], []
    for path in sorted(paths):
        try:
            data = inspect_image(path)
            items.append({"file": path.name, **{key: data[key] for key in ("sha256", "dhash", "width", "height")}})
        except (ValueError, OSError):
            errors.append({"file": path.name, "status": "unreadable_or_outside_image_limits"})
    for left, right in combinations(items, 2):
        exact = left["sha256"] == right["sha256"]
        bits = (int(left["dhash"], 16) ^ int(right["dhash"], 16)).bit_count()
        informative = all(row["dhash"] not in {"0000000000000000", "ffffffffffffffff"} for row in (left, right))
        if exact or informative and bits <= distance:
            matches.append({"files": [left["file"], right["file"]], "sha256": [left["sha256"], right["sha256"]],
                "kind": "identical_bytes" if exact else "visual_similarity_candidate", "dhash_distance": bits,
                "review_required": not exact})
    return {"schema_version": "local-image-comparison-v1", "images": items, "errors": errors, "matches": matches[:200],
        "matches_truncated": len(matches) > 200, "matching_pairs": len(matches),
        "network_requests": 0, "distance_limit": distance, "method": "SHA-256 equality and 64-bit whole-image dHash distance. Low-information perceptual hashes are excluded. Similarity is not identity, authenticity, original publication or location proof."}
