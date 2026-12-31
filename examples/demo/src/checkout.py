"""Synthetic example, not connected to a service."""
from pricing import total_price


def checkout(quantity: int, unit_price: int) -> int:
    return total_price(quantity, unit_price)
