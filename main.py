import os
from bidder import register_bidder, submit_bid, setup_auction
from authority import decrypt_bids, setup_authority

if not os.path.exists("keys"):
    os.mkdir("keys")

def initialize_files():
    if not os.path.exists("ledger.json"):
        with open("ledger.json", "w") as f:
            f.write("[]")

    if not os.path.exists("bids.json"):
        with open("bids.json", "w") as f:
            f.write("[]")

    # ensure auctions file exists
    if not os.path.exists("auctions.json"):
        with open("auctions.json", "w") as f:
            f.write("[]")

initialize_files()

def main():
    while True:
        print("\n--- CSePS System ---")
        print("1. Setup Authority")
        print("2. Register Bidder")
        print("3. Setup Auction")
        print("4. Submit Bid")
        print("5. Decrypt Bids (After Deadline)")
        print("6. Exit")

        choice = input("Select option: ")

        if choice == "1":
            setup_authority()
        elif choice == "2":
            register_bidder()
        elif choice == "3":
            setup_auction()
        elif choice == "4":
            submit_bid()
        elif choice == "5":
            decrypt_bids()
        elif choice == "6":
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()