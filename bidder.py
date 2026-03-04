import json
import os
import datetime
from crypto_utils import *

KEY_FOLDER = "keys"

def register_bidder():
    name = input("Enter bidder name: ")

    private_key, public_key = generate_keys()

    save_private_key(private_key, f"{KEY_FOLDER}/{name}_private.pem")
    save_public_key(public_key, f"{KEY_FOLDER}/{name}_public.pem")

    print("Bidder registered successfully.")


def submit_bid():
    name = input("Enter bidder name: ")

    private_path = f"{KEY_FOLDER}/{name}_private.pem"
    if not os.path.exists(private_path):
        print("Bidder not registered.")
        return

    private_key = load_private_key(private_path)
    authority_public = load_public_key(f"{KEY_FOLDER}/authority_public.pem")

    bid_text = input("Enter your bid amount/details: ")

    # Hash the original bid text
    bid_hash = hash_bid(bid_text)

    # Sign the hash
    signature = sign_data(private_key, bid_hash)

    # Encrypt the bid text
    encrypted_bid = encrypt_bid(authority_public, bid_text)

    timestamp = str(datetime.datetime.now())

    # -----------------------------
    # Store ONLY encrypted data in bids.json
    # -----------------------------
    bid_entry = {
        "bidder": name,
        "encrypted_bid": encrypted_bid
    }

    with open("bids.json", "r+") as f:
        data = json.load(f)
        data.append(bid_entry)
        f.seek(0)
        json.dump(data, f, indent=4)

    # -----------------------------
    # Store verification data in ledger.json
    # -----------------------------
    ledger_entry = {
        "bidder": name,
        "hash": bid_hash,
        "signature": signature,
        "timestamp": timestamp
    }

    with open("ledger.json", "r+") as f:
        data = json.load(f)
        data.append(ledger_entry)
        f.seek(0)
        json.dump(data, f, indent=4)

    print("Bid submitted successfully.")