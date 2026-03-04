import json
import datetime
from crypto_utils import *

# DEADLINE = datetime.datetime(2026, 3, 10, 12, 0)
DEADLINE = datetime.datetime(2024, 1, 1, 0, 0)
def setup_authority():
    private_key, public_key = generate_keys()
    save_private_key(private_key, "keys/authority_private.pem")
    save_public_key(public_key, "keys/authority_public.pem")
    print("Authority keys generated.")


def decrypt_bids():
    if datetime.datetime.now() < DEADLINE:
        print("Cannot decrypt before deadline!")
        return

    admin1 = input("Admin 1 password: ")
    admin2 = input("Admin 2 password: ")

    if admin1 != "admin1" or admin2 != "admin2":
        print("Multi-party approval failed.")
        return

    authority_private = load_private_key("keys/authority_private.pem")

    # Load BOTH files
    with open("bids.json", "r") as f:
        bids = json.load(f)

    with open("ledger.json", "r") as f:
        ledger = json.load(f)

    print("\n--- Decrypted Bids ---")

    for bid in bids:
        bidder_name = bid["bidder"]

        # Find matching ledger entry
        ledger_entry = next(
            (entry for entry in ledger if entry["bidder"] == bidder_name),
            None
        )

        if not ledger_entry:
            print(f"\nNo ledger entry found for {bidder_name}")
            continue

        try:
            decrypted = decrypt_bid(
                authority_private,
                bid["encrypted_bid"]
            )
        except Exception:
            print(f"\nBidder: {bidder_name}")
            print("Decryption failed!")
            continue

        # Recalculate hash
        recalculated_hash = hash_bid(decrypted)

        # Load bidder public key
        public_key = load_public_key(
            f"keys/{bidder_name}_public.pem"
        )

        # Verify signature (signature was made on hash)
        valid_signature = verify_signature(
            public_key,
            ledger_entry["hash"],
            ledger_entry["signature"]
        )

        # Check integrity
        integrity_ok = recalculated_hash == ledger_entry["hash"]

        print("\nBidder:", bidder_name)
        print("Decrypted Bid:", decrypted)
        print("Integrity Check:", integrity_ok)
        print("Signature Valid:", valid_signature)