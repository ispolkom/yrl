"""Geometry for a synthetic local viewer layout; no capture or input."""
from dataclasses import dataclass
import math


@dataclass(frozen=True)
class Rectangle:
    x: float
    y: float
    width: float
    height: float


def fitted_rectangle(width, height, image_width, image_height):
    """Fit the entire rectangle without distorting its aspect ratio."""
    if any(not math.isfinite(value) or value <= 0
           for value in (width, height, image_width, image_height)):
        return None
    scale = min(width / image_width, height / image_height)
    w, h = image_width * scale, image_height * scale
    return Rectangle(max(0., (width - w) / 2), max(0., (height - h) / 2), w, h)
