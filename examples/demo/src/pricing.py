"""Calculate an example total in integer units."""


def total_price(quantity: int, unit_price: int) -> int:
    if quantity < 0 or unit_price < 0:
        raise ValueError("negative input")
    return quantity * unit_price
