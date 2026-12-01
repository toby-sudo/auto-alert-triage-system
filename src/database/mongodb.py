
import os

import certifi
from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.errors import PyMongoError

load_dotenv()

MONGODB_URI = os.getenv("MONGODB_URI")
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE")

if not MONGODB_URI:
    raise RuntimeError("MONGODB_URI is missing from the .env file")

if not MONGODB_DATABASE:
    raise RuntimeError("MONGODB_DATABASE is missing from the .env file")


client = MongoClient(
    MONGODB_URI,
    tlsCAFile=certifi.where(),
    serverSelectionTimeoutMS=10000,
)

database = client[MONGODB_DATABASE]

# MongoDB collections
events_collection = database["events"]
alerts_collection = database["alerts"]
incidents_collection = database["incidents"]
ml_findings_collection = database["ml_findings"]
investigations_collection = database["investigations"]


def test_connection() -> bool:
    """Check whether MongoDB Atlas is reachable."""

    try:
        client.admin.command("ping")
        print("MongoDB Atlas connection successful!")
        print(f"Database: {MONGODB_DATABASE}")
        return True

    except PyMongoError as error:
        print("MongoDB Atlas connection failed.")
        print(f"Error: {error}")
        return False
