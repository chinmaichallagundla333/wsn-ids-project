import sqlite3
import pandas as pd

# Connect to the database
conn = sqlite3.connect('wsn.db')

# 1. Check Users
print("--- USERS TABLE ---")
try:
    users = pd.read_sql_query("SELECT * FROM userstable", conn)
    print(users)
except:
    print("User table empty or not found.")

# 2. Check Network Logs
print("\n--- NETWORK LOGS (First 5 rows) ---")
try:
    logs = pd.read_sql_query("SELECT * FROM networklogs LIMIT 5", conn)
    print(logs)
except:
    print("Logs table empty or not found.")

conn.close()