from lib import *
import re
raw = bytearray.fromhex(json.load(open("plan-account.json"))["transactions"][0]["raw"][2:]); raw[3000] ^= 1
while time.time() < G + 97: time.sleep(.5)
print("tampered proof:", {k: v.get("error", v) for k, v in every("eth_sendRawTransaction", "0x" + raw.hex()).items()})
