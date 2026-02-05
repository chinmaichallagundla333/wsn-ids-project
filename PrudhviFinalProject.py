import streamlit as st
import pandas as pd
import numpy as np
import time
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix
import sqlite3
import hashlib

# --- PAGE CONFIGURATION ---
st.set_page_config(page_title="WSN Intrusion Detection (DB Connected)", layout="wide")

# --- CSS STYLING ---
st.markdown("""
<style>
    .success-text { color: green; font-weight: bold; font-size: 16px; }
    .danger-text { color: red; font-weight: bold; font-size: 16px; }
    .stButton>button { width: 100%; }
</style>
""", unsafe_allow_html=True)

# ==========================================
# 1. DATABASE BACKEND FUNCTIONS
# ==========================================

def make_hashes(password):
    """Securely hash passwords so they aren't stored as plain text."""
    return hashlib.sha256(str.encode(password)).hexdigest()

def check_hashes(password, hashed_text):
    """Verify a password against its hash."""
    if make_hashes(password) == hashed_text:
        return hashed_text
    return False

def create_connection():
    """Establish connection to the SQLite database file."""
    # check_same_thread=False is needed for Streamlit's multi-threaded environment
    conn = sqlite3.connect('wsn.db', check_same_thread=False)
    return conn

def create_table():
    """Initialize the database tables if they don't exist."""
    conn = create_connection()
    c = conn.cursor()
    # Table for Users
    c.execute('CREATE TABLE IF NOT EXISTS userstable(username TEXT, password TEXT)')
    # Table for Network Traffic Logs
    c.execute('''CREATE TABLE IF NOT EXISTS networklogs(
                    time TEXT, 
                    rssi REAL, 
                    energy REAL, 
                    true_label TEXT, 
                    pred_label TEXT, 
                    is_intrusion INTEGER)''')
    conn.commit()
    conn.close()

def add_userdata(username, password):
    """Register a new user."""
    conn = create_connection()
    c = conn.cursor()
    c.execute('INSERT INTO userstable(username, password) VALUES (?,?)', (username, password))
    conn.commit()
    conn.close()

def login_user(username, password):
    """Check if user credentials are correct."""
    conn = create_connection()
    c = conn.cursor()
    c.execute('SELECT * FROM userstable WHERE username =? AND password = ?', (username, password))
    data = c.fetchall()
    conn.close()
    return data

def log_packet_to_db(packet):
    """Save a single network packet to the database."""
    conn = create_connection()
    c = conn.cursor()
    # Convert boolean 'Is_Intrusion' to integer (1 or 0) for SQLite
    is_intrusion_val = 1 if packet['Is_Intrusion'] else 0
    
    c.execute('INSERT INTO networklogs(time, rssi, energy, true_label, pred_label, is_intrusion) VALUES (?,?,?,?,?,?)', 
              (packet['Time'], packet['RSSI'], packet['Energy'], packet['True_Label'], packet['Predicted_Label'], is_intrusion_val))
    conn.commit()
    conn.close()

def fetch_all_logs():
    """Retrieve all historical network logs for analysis."""
    conn = create_connection()
    try:
        df = pd.read_sql_query("SELECT * FROM networklogs", conn)
        return df
    except:
        return pd.DataFrame() # Return empty if table doesn't exist yet
    finally:
        conn.close()

# Initialize Database Tables on App Startup
create_table()

# ==========================================
# 2. SESSION STATE & HELPER FUNCTIONS
# ==========================================

if 'logged_in' not in st.session_state:
    st.session_state['logged_in'] = False
if 'user_name' not in st.session_state:
    st.session_state['user_name'] = ""
if 'run_detection' not in st.session_state:
    st.session_state['run_detection'] = False

def simulate_packet():
    """Generates a random network packet."""
    attack_types = ['Normal', 'Normal', 'Normal', 'Flooding', 'Blackhole', 'TDMA Attack', 'Sybil']
    
    # Pick a "True" label
    true_label = np.random.choice(attack_types, p=[0.4, 0.2, 0.1, 0.1, 0.1, 0.05, 0.05])
    
    # Generate fake sensor metrics
    if true_label == 'Normal':
        rssi = np.random.uniform(-50, -30)
        energy = np.random.uniform(80, 100)
    else:
        rssi = np.random.uniform(-90, -70)
        energy = np.random.uniform(10, 40)
        
    # Simulate Model Prediction (90% Accuracy)
    if np.random.rand() > 0.1:
        pred_label = true_label 
    else:
        pred_label = np.random.choice(attack_types)

    return {
        'Time': time.strftime("%H:%M:%S"),
        'RSSI': round(rssi, 2),
        'Energy': round(energy, 2),
        'True_Label': true_label,
        'Predicted_Label': pred_label,
        'Is_Intrusion': pred_label != 'Normal'
    }

# ==========================================
# 3. MAIN APP UI
# ==========================================

st.sidebar.title("Network Intrusion Detection")
st.sidebar.markdown("---")
options = ["Signup/Login", "Dashboard", "Network Intrusion Detection App", "Analysis Reports"]
selection = st.sidebar.radio("Navigate", options)

# --- PAGE 1: SIGNUP/LOGIN (DB INTEGRATED) ---
if selection == "Signup/Login":
    st.title("Secure Access Gateway")
    auth_mode = st.radio("Select Option", ["Login", "Signup"])
    
    if auth_mode == "Login":
        email = st.text_input("Email")
        password = st.text_input("Password", type="password")
        if st.button("Login"):
            hashed_pswd = make_hashes(password)
            result = login_user(email, hashed_pswd)
            if result:
                st.session_state['logged_in'] = True
                st.session_state['user_name'] = email.split('@')[0]
                st.success(f"Welcome back, {st.session_state['user_name']}!")
            else:
                st.error("Incorrect Email or Password")
                
    elif auth_mode == "Signup":
        new_email = st.text_input("New Email")
        new_pass = st.text_input("New Password", type="password")
        if st.button("Signup"):
            try:
                add_userdata(new_email, make_hashes(new_pass))
                st.success("Account created successfully! Please go to Login.")
            except Exception as e:
                st.error(f"Error creating account: {e}")

# --- PAGE 2: DASHBOARD (DB STATS) ---
elif selection == "Dashboard":
    if not st.session_state['logged_in']:
        st.warning("Please Login first.")
    else:
        st.title(f"Admin Dashboard: {st.session_state['user_name']}")
        st.info(f"System Backend: SQLite Database (wsn.db)")
        
        # Fetch stats directly from DB
        df_logs = fetch_all_logs()
        
        col1, col2 = st.columns(2)
        if not df_logs.empty:
            total_packets = len(df_logs)
            total_intrusions = len(df_logs[df_logs['is_intrusion'] == 1])
            col1.metric("Total Packets Logged (All Time)", total_packets)
            col2.metric("Total Intrusions Detected", total_intrusions)
        else:
            col1.metric("Total Packets Logged", 0)
            col2.metric("Total Intrusions Detected", 0)

# --- PAGE 3: DETECTION APP (SAVES TO DB) ---
elif selection == "Network Intrusion Detection App":
    st.title("Real-Time WSN Traffic Monitor")
    st.write("This module simulates traffic and **saves every packet to the database**.")

    c1, c2, c3 = st.columns([1, 1, 2])
    if c1.button("Start Monitor"):
        st.session_state['run_detection'] = True
    if c2.button("Stop Monitor"):
        st.session_state['run_detection'] = False
    
    # Note: "Reset Data" now only clears the screen in the logic, 
    # but we usually don't delete DB history easily. 
    # If you want to delete DB history, you'd need a specific SQL command.
    
    placeholder = st.empty()
    
    if st.session_state['run_detection']:
        while st.session_state['run_detection']:
            packet = simulate_packet()
            
            # --- CRITICAL: SAVE TO DB ---
            log_packet_to_db(packet)
            # ---------------------------
            
            with placeholder.container():
                m1, m2, m3 = st.columns(3)
                m1.metric("RSSI (Signal)", f"{packet['RSSI']} dBm")
                m2.metric("Node Energy", f"{packet['Energy']}%")
                m3.metric("Prediction", packet['Predicted_Label'])
                
                if not packet['Is_Intrusion']:
                    st.markdown(f'<div class="success-text">✅ [{packet["Time"]}] Packet Safe - Type: {packet["Predicted_Label"]}</div>', unsafe_allow_html=True)
                else:
                    st.markdown(f'<div class="danger-text">⚠️ [{packet["Time"]}] INTRUSION DETECTED - Type: {packet["Predicted_Label"]}</div>', unsafe_allow_html=True)
                
                st.write("---")
                st.caption("Data is being written to 'wsn.db'...")
            
            time.sleep(0.8)

# --- PAGE 4: DYNAMIC ANALYSIS (READS FROM DB) ---
elif selection == "Analysis Reports":
    st.title("Network Analysis Reports")
    
    # --- CRITICAL: LOAD FROM DB ---
    df = fetch_all_logs()
    # -----------------------------
    
    if df.empty:
        st.warning("No data found in the database. Please run the **'Network Intrusion Detection App'** to generate logs.")
    else:
        st.success(f"Analysis generated from {len(df)} historical records stored in Database.")

        # --- GRAPH 1: ATTACK DISTRIBUTION ---
        st.subheader("1. All-Time Attack Distribution")
        fig1, ax1 = plt.subplots(figsize=(8, 4))
        sns.countplot(y='pred_label', data=df, palette='viridis', order=df['pred_label'].value_counts().index, ax=ax1)
        ax1.set_xlabel("Count")
        ax1.set_ylabel("Traffic Type")
        st.pyplot(fig1)

        # --- GRAPH 2: CONFUSION MATRIX ---
        st.subheader("2. System Accuracy (Confusion Matrix)")
        labels = df['true_label'].unique()
        
        if len(labels) > 1:
            cm = confusion_matrix(df['true_label'], df['pred_label'], labels=labels)
            fig2, ax2 = plt.subplots(figsize=(8, 6))
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=labels, yticklabels=labels, ax=ax2)
            ax2.set_xlabel('Predicted Label')
            ax2.set_ylabel('True Label')
            st.pyplot(fig2)
        else:
            st.info("Not enough data variety to generate Confusion Matrix yet.")

        # --- GRAPH 3: SIGNAL STRENGTH ---
        st.subheader("3. Historical Signal Strength (RSSI)")
        fig3, ax3 = plt.subplots(figsize=(10, 3))
        # Reset index to use it as a time sequence
        df_reset = df.reset_index()
        ax3.plot(df_reset.index, df_reset['rssi'], color='orange', linewidth=1)
        ax3.set_xlabel("Packet Sequence ID")
        ax3.set_ylabel("Signal Strength (dBm)")
        ax3.grid(True, alpha=0.3)
        st.pyplot(fig3)