
import os

# Force in-memory storage during automated tests.
# Tests must never write data to the production MongoDB Atlas database.
os.environ["SOC_STORAGE_BACKEND"] = "memory"
