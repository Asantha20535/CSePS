import json
import os
import datetime
from crypto_utils import *


def load_auctions():
    """Load auctions from auctions.json."""
    if not os.path.exists("auctions.json"):
        return {}
    with open("auctions.json", "r") as f:
        try:
            auctions = json.load(f)
        except Exception:
            return {}
    # Build a dict mapping auction name to deadline
    return {a["name"]: a["deadline"] for a in auctions}


def setup_authority():
    private_key, public_key = generate_keys()
    save_private_key(private_key, "keys/authority_private.pem")
    save_public_key(public_key, "keys/authority_public.pem")
    print("Authority keys generated.")


def decrypt_bids():
    # ask for approval first, then load auctions so any manual edits apply immediately
    admin1 = input("Admin 1 password: ")
    admin2 = input("Admin 2 password: ")

    if admin1 != "admin1" or admin2 != "admin2":
        print("Multi-party approval failed.")
        return

    # load auctions only after approval
    auctions = load_auctions()
    if not auctions:
        print("No auctions found.")
        return

    authority_private = load_private_key("keys/authority_private.pem")

    # Load BOTH files
    with open("bids.json", "r") as f:
        bids = json.load(f)

    with open("ledger.json", "r") as f:
        ledger = json.load(f)

    # ask which auction to decrypt
    auction_names = list(auctions.keys())
    if not auction_names:
        print("No auctions defined.")
        return
    print("Available auctions:")
    for idx, name in enumerate(auction_names, 1):
        print(f"{idx}. {name} (deadline: {auctions[name]})")
    choice = input("Select auction to decrypt (number): ")
    try:
        sel_idx = int(choice) - 1
        if sel_idx < 0 or sel_idx >= len(auction_names):
            print("Invalid selection.")
            return
        selected_auction = auction_names[sel_idx]
    except Exception:
        print("Invalid input.")
        return

    # enforce deadline for selected auction
    # reload again in case the auction date changed between selection and now
    auctions = load_auctions()
    deadline_str = auctions.get(selected_auction)
    if deadline_str is None:
        print(f"Auction '{selected_auction}' disappeared from file.")
        return
    try:
        deadline = datetime.datetime.fromisoformat(deadline_str)
    except Exception:
        print(f"Invalid deadline format for auction '{selected_auction}'.")
        return
    if datetime.datetime.now() < deadline:
        print(f"Cannot decrypt yet; auction deadline {deadline} not reached.")
        return

    print("\n--- Decrypted Bids ---")

    for bid_idx, bid in enumerate(bids):
        if bid.get("auction") != selected_auction:
            continue
        bidder_name = bid["bidder"]
        auction_name = selected_auction

        # Use matching index from ledger (bids and ledger are appended in sync)
        if bid_idx >= len(ledger):
            print(f"\nNo ledger entry found for {bidder_name}")
            continue
        ledger_entry = ledger[bid_idx]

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
        print("Auction:", auction_name)
        print("Decrypted Bid:", decrypted)
        print("Integrity Check:", integrity_ok)
        print("Signature Valid:", valid_signature)