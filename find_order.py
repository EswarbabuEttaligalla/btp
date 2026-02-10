from ecc_operations import *

curve = EllipticCurve(-1, 188, 751)
P = (0, 376)

Q = P
n = 1

while Q is not None and n < 2000:
    Q = curve.point_addition(Q, P)
    n += 1
    if n % 100 == 0:
        print(f"Checked {n} multiples...")

if Q is None:
    print(f'Order of P = {n}')
else:
    print(f'Order of P > {n}')
