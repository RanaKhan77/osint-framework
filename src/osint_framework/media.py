"""Small local image inspection. No network, face matching or location inference."""

import hashlib
import io
import warnings
from pathlib import Path


def inspect_image(file):
    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
    except ImportError as exc:
        raise ValueError("Install the documents extra for image inspection") from exc
    with Path(file).open("rb") as stream:
        raw = stream.read(10_000_001)
    if len(raw) > 10_000_000:
        raise ValueError("Image exceeds 10 MB")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw)) as image:
                if image.width * image.height > 20_000_000:
                    raise ValueError("Image exceeds 20 million pixels")
                if getattr(image, "n_frames", 1) > 1:
                    raise ValueError("Use a single still image; animated media requires frame selection")
                image.load()
                exif = image.getexif()
                # Deliberate allowlist: no embedded GPS, serial numbers or owner fields.
                metadata = {name: str(exif[tag])[:500] for tag, name in
                            ((271, "camera_make"), (272, "camera_model"), (305, "software"),
                             (306, "modified_time_unverified"), (274, "orientation")) if tag in exif}
                normalized = ImageOps.exif_transpose(image).convert("L").resize((9, 8))
                pixels = list(normalized.tobytes())
                bits = 0
                for y in range(8):
                    for x in range(8):
                        bits = (bits << 1) | (pixels[y * 9 + x] > pixels[y * 9 + x + 1])
                return {"schema_version": "local-image-v1", "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw), "format": image.format, "width": image.width, "height": image.height,
                    "dhash": f"{bits:016x}", "dhash_algorithm": "grayscale-9x8-horizontal-v1",
                    "metadata": metadata, "gps_present_but_omitted": 34853 in exif,
                    "notes": ["Metadata is editable and is not proof of capture time, place or ownership.",
                              "A matching perceptual hash alone does not establish identical images or identity."]}
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError("Unsupported, corrupt or oversized image") from exc
