import json
import os
import datetime
from crypto_utils import *

KEY_FOLDER = "keys"

AUCTIONS_FILE = "auctions.json"


def load_auctions():
    """Return list of auctions from disk, creating file if needed."""
    if not os.path.exists(AUCTIONS_FILE):
        with open(AUCTIONS_FILE, "w") as f:
            f.write("[]")
    with open(AUCTIONS_FILE, "r") as f:
        return json.load(f)


def save_auctions(auctions):
    with open(AUCTIONS_FILE, "w") as f:
        json.dump(auctions, f, indent=4)


def choose_auction():
    auctions = load_auctions()
    if not auctions:
        print("No auctions available.")
        return None
    now = datetime.datetime.now()
    print("Available auctions:")
    for idx, a in enumerate(auctions, 1):
        try:
            deadline = datetime.datetime.fromisoformat(a["deadline"])
        except Exception:
            deadline = None
        status = "OPEN" if deadline and now < deadline else "CLOSED"
        print(f"{idx}. {a['name']} (deadline: {a['deadline']}) [{status}]")
    choice = input("Select auction number: ")
    try:
        idx = int(choice) - 1
        if idx < 0 or idx >= len(auctions):
            print("Invalid selection.")
            return None
        sel = auctions[idx]
        deadline = datetime.datetime.fromisoformat(sel["deadline"])
        if now >= deadline:
            print("Auction deadline has passed.")
            return None
        return sel["name"]
    except Exception:
        print("Invalid input.")
        return None


def register_bidder():
    name = input("Enter bidder name: ")

    private_key, public_key = generate_keys()

    save_private_key(private_key, f"{KEY_FOLDER}/{name}_private.pem")
    save_public_key(public_key, f"{KEY_FOLDER}/{name}_public.pem")

    print("Bidder registered successfully.")


def setup_auction():
    """Add a new auction with name and deadline."""
    name = input("Auction name: ")
    deadline_input = input("Deadline (YYYY-MM-DD HH:MM): ")
    try:
        deadline = datetime.datetime.strptime(deadline_input, "%Y-%m-%d %H:%M")
    except ValueError:
        print("Invalid date format.")
        return

    auctions = load_auctions()
    auctions.append({"name": name, "deadline": deadline.isoformat()})
    save_auctions(auctions)
    print(f"Auction '{name}' set up with deadline {deadline}.")


def submit_bid():
    name = input("Enter bidder name: ")

    private_path = f"{KEY_FOLDER}/{name}_private.pem"
    if not os.path.exists(private_path):
        print("Bidder not registered.")
        return

    # choose which auction to bid in
    auction = choose_auction()
    if not auction:
        return

    # Check if bidder already has a bid for this auction
    with open("bids.json", "r") as f:
        existing_bids = json.load(f)
    
    if any(bid["bidder"] == name and bid.get("auction") == auction for bid in existing_bids):
        print(f"You have already submitted a bid for auction '{auction}'.")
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
        "auction": auction,
        "encrypted_bid": encrypted_bid
    }

    with open("bids.json", "r+") as f:
        data = json.load(f)
        data.append(bid_entry)
        f.seek(0)
        json.dump(data, f, indent=4)
        f.truncate()

    # -----------------------------
    # Store verification data in ledger.json
    # -----------------------------
    ledger_entry = {
        "bidder": name,
        "auction": auction,
        "hash": bid_hash,
        "signature": signature,
        "timestamp": timestamp
    }

    with open("ledger.json", "r+") as f:
        data = json.load(f)
        data.append(ledger_entry)
        f.seek(0)
        json.dump(data, f, indent=4)
        f.truncate()

    print("Bid submitted successfully.")