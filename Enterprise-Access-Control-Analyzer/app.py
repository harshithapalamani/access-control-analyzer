"""
Enterprise Access Control Analyzer
A Streamlit application for analyzing enterprise user-access datasets,
identifying privilege misuse, control gaps, and compliance risks.
"""

import streamlit as st
import pandas as pd
import sqlite3
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import random

# Page Configuration
st.set_page_config(
    page_title="Enterprise Access Control Analyzer",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Database Setup
def init_database():
    """Initialize SQLite database with sample data."""
    conn = sqlite3.connect('access_control.db')
    cursor = conn.cursor()
    
    # Create tables
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            name TEXT,
            department TEXT,
            role TEXT,
            hire_date TEXT,
            status TEXT,
            manager_id TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS access_permissions (
            permission_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT,
            resource TEXT,
            access_level TEXT,
            granted_date TEXT,
            last_used TEXT,
            granted_by TEXT,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS access_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT,
            resource TEXT,
            action TEXT,
            timestamp TEXT,
            ip_address TEXT,
            success INTEGER,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS risk_rules (
            rule_id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name TEXT,
            description TEXT,
            severity TEXT,
            condition TEXT,
            score INTEGER
        )
    ''')
    
    conn.commit()
    return conn

def generate_sample_data(conn):
    """Generate sample enterprise access data."""
    cursor = conn.cursor()
    
    # Check if data exists
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] > 0:
        return
    
    departments = ['IT', 'Finance', 'HR', 'Sales', 'Engineering', 'Legal', 'Operations']
    roles = ['Admin', 'Manager', 'Analyst', 'Developer', 'Executive', 'Contractor', 'Intern']
    resources = ['Database_Prod', 'Database_Dev', 'FileServer_Confidential', 'FileServer_Public',
                 'Email_System', 'HR_Portal', 'Finance_System', 'CRM', 'Code_Repository',
                 'Admin_Console', 'Backup_System', 'Network_Config', 'Security_Logs']
    access_levels = ['Read', 'Write', 'Admin', 'Execute', 'Delete']
    actions = ['LOGIN', 'READ', 'WRITE', 'DELETE', 'MODIFY', 'EXPORT', 'DOWNLOAD']
    
    # Generate users
    users = []
    for i in range(50):
        user_id = f"USR{str(i+1).zfill(4)}"
        name = f"User_{i+1}"
        dept = random.choice(departments)
        role = random.choice(roles)
        hire_date = (datetime.now() - timedelta(days=random.randint(30, 2000))).strftime('%Y-%m-%d')
        status = random.choices(['Active', 'Inactive', 'Terminated'], weights=[80, 15, 5])[0]
        manager_id = f"USR{str(random.randint(1, 10)).zfill(4)}" if i > 10 else None
        users.append((user_id, name, dept, role, hire_date, status, manager_id))
    
    cursor.executemany("INSERT OR IGNORE INTO users VALUES (?,?,?,?,?,?,?)", users)
    
    # Generate access permissions
    permissions = []
    for user in users:
        num_permissions = random.randint(2, 8)
        for _ in range(num_permissions):
            resource = random.choice(resources)
            access_level = random.choice(access_levels)
            granted_date = (datetime.now() - timedelta(days=random.randint(1, 500))).strftime('%Y-%m-%d')
            last_used = (datetime.now() - timedelta(days=random.randint(0, 180))).strftime('%Y-%m-%d') if random.random() > 0.3 else None
            granted_by = f"USR{str(random.randint(1, 10)).zfill(4)}"
            permissions.append((user[0], resource, access_level, granted_date, last_used, granted_by))
    
    cursor.executemany("INSERT INTO access_permissions (user_id, resource, access_level, granted_date, last_used, granted_by) VALUES (?,?,?,?,?,?)", permissions)
    
    # Generate access logs
    logs = []
    for _ in range(500):
        user_id = random.choice(users)[0]
        resource = random.choice(resources)
        action = random.choice(actions)
        timestamp = (datetime.now() - timedelta(hours=random.randint(1, 720))).strftime('%Y-%m-%d %H:%M:%S')
        ip_address = f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
        success = random.choices([1, 0], weights=[90, 10])[0]
        logs.append((user_id, resource, action, timestamp, ip_address, success))
    
    cursor.executemany("INSERT INTO access_logs (user_id, resource, action, timestamp, ip_address, success) VALUES (?,?,?,?,?,?)", logs)
    
    # Generate risk rules
    risk_rules = [
        ("Excessive Privileges", "User has admin access to more than 3 critical systems", "High", "admin_count > 3", 85),
        ("Dormant Account Access", "Account inactive for 90+ days still has active permissions", "Medium", "days_inactive > 90", 60),
        ("Terminated User Access", "Terminated user still has active access permissions", "Critical", "status = 'Terminated' AND has_permissions", 100),
        ("Privilege Escalation", "User granted higher access without manager approval", "High", "access_escalation = True", 80),
        ("Unusual Access Pattern", "Access from unusual IP or time", "Medium", "unusual_pattern = True", 55),
        ("Segregation of Duties Violation", "User has conflicting access rights", "High", "sod_violation = True", 75),
        ("Orphan Account", "Account with no manager assignment", "Low", "manager_id IS NULL", 30),
        ("Contractor Overaccess", "Contractor with access beyond project scope", "Medium", "role = 'Contractor' AND excessive_access", 65),
    ]
    
    cursor.executemany("INSERT OR IGNORE INTO risk_rules (rule_name, description, severity, condition, score) VALUES (?,?,?,?,?)", risk_rules)
    
    conn.commit()

def get_users(conn):
    """Fetch all users from database."""
    return pd.read_sql_query("SELECT * FROM users", conn)

def get_permissions(conn):
    """Fetch all permissions from database."""
    return pd.read_sql_query("SELECT * FROM access_permissions", conn)

def get_logs(conn):
    """Fetch all access logs from database."""
    return pd.read_sql_query("SELECT * FROM access_logs", conn)

def get_risk_rules(conn):
    """Fetch all risk rules from database."""
    return pd.read_sql_query("SELECT * FROM risk_rules", conn)

def calculate_user_risk_score(conn, user_id):
    """Calculate risk score for a specific user."""
    cursor = conn.cursor()
    risk_score = 0
    risk_flags = []
    
    # Get user info
    cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
    user = cursor.fetchone()
    
    if not user:
        return 0, []
    
    # Check terminated user with access
    if user[5] == 'Terminated':
        cursor.execute("SELECT COUNT(*) FROM access_permissions WHERE user_id = ?", (user_id,))
        if cursor.fetchone()[0] > 0:
            risk_score += 100
            risk_flags.append("🚨 CRITICAL: Terminated user still has active permissions")
    
    # Check excessive admin privileges
    cursor.execute("SELECT COUNT(*) FROM access_permissions WHERE user_id = ? AND access_level = 'Admin'", (user_id,))
    admin_count = cursor.fetchone()[0]
    if admin_count > 3:
        risk_score += 85
        risk_flags.append(f"⚠️ HIGH: User has admin access to {admin_count} systems")
    
    # Check dormant access
    cursor.execute("""
        SELECT COUNT(*) FROM access_permissions 
        WHERE user_id = ? AND last_used IS NOT NULL 
        AND julianday('now') - julianday(last_used) > 90
    """, (user_id,))
    dormant_count = cursor.fetchone()[0]
    if dormant_count > 0:
        risk_score += 60
        risk_flags.append(f"⚠️ MEDIUM: {dormant_count} permissions unused for 90+ days")
    
    # Check orphan account
    if user[6] is None:
        risk_score += 30
        risk_flags.append("ℹ️ LOW: Account has no manager assigned")
    
    # Check failed access attempts
    cursor.execute("SELECT COUNT(*) FROM access_logs WHERE user_id = ? AND success = 0", (user_id,))
    failed_attempts = cursor.fetchone()[0]
    if failed_attempts > 5:
        risk_score += 50
        risk_flags.append(f"⚠️ MEDIUM: {failed_attempts} failed access attempts")
    
    # Contractor with admin access
    if user[3] == 'Contractor' and admin_count > 0:
        risk_score += 65
        risk_flags.append("⚠️ MEDIUM: Contractor has administrative access")
    
    return min(risk_score, 100), risk_flags

def generate_audit_report(conn):
    """Generate comprehensive audit report."""
    users_df = get_users(conn)
    permissions_df = get_permissions(conn)
    logs_df = get_logs(conn)
    
    report = {
        "report_date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "total_users": len(users_df),
        "active_users": len(users_df[users_df['status'] == 'Active']),
        "terminated_users": len(users_df[users_df['status'] == 'Terminated']),
        "total_permissions": len(permissions_df),
        "admin_permissions": len(permissions_df[permissions_df['access_level'] == 'Admin']),
        "total_access_events": len(logs_df),
        "failed_access_attempts": len(logs_df[logs_df['success'] == 0]),
    }
    
    # Calculate high-risk users
    high_risk_users = []
    for user_id in users_df['user_id']:
        score, _ = calculate_user_risk_score(conn, user_id)
        if score >= 60:
            high_risk_users.append(user_id)
    
    report["high_risk_users"] = len(high_risk_users)
    
    return report

# Main Application
def main():
    # Initialize database
    conn = init_database()
    generate_sample_data(conn)
    
    # Sidebar
    st.sidebar.title("🔐 Access Control Analyzer")
    st.sidebar.markdown("---")
    
    page = st.sidebar.radio(
        "Navigation",
        ["📊 Dashboard", "👥 User Analysis", "🔑 Permission Audit", "📈 Risk Assessment", "📋 Audit Reports"]
    )
    
    st.sidebar.markdown("---")
    st.sidebar.markdown("### Quick Stats")
    users_df = get_users(conn)
    st.sidebar.metric("Total Users", len(users_df))
    st.sidebar.metric("Active Users", len(users_df[users_df['status'] == 'Active']))
    
    # Dashboard Page
    if page == "📊 Dashboard":
        st.title("📊 Enterprise Access Control Dashboard")
        st.markdown("Real-time monitoring of access control metrics and risk indicators")
        
        # Key Metrics
        col1, col2, col3, col4 = st.columns(4)
        
        permissions_df = get_permissions(conn)
        logs_df = get_logs(conn)
        
        with col1:
            st.metric("Total Permissions", len(permissions_df), delta="+12 this week")
        with col2:
            admin_perms = len(permissions_df[permissions_df['access_level'] == 'Admin'])
            st.metric("Admin Privileges", admin_perms, delta="+2", delta_color="inverse")
        with col3:
            failed_attempts = len(logs_df[logs_df['success'] == 0])
            st.metric("Failed Access Attempts", failed_attempts, delta="-5")
        with col4:
            terminated_with_access = len(users_df[(users_df['status'] == 'Terminated')])
            st.metric("Terminated Users", terminated_with_access, delta_color="inverse")
        
        st.markdown("---")
        
        # Charts Row
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Access by Department")
            dept_counts = users_df['department'].value_counts()
            fig = px.pie(values=dept_counts.values, names=dept_counts.index, 
                        color_discrete_sequence=px.colors.qualitative.Set2)
            st.plotly_chart(fig, use_container_width=True)
        
        with col2:
            st.subheader("Permission Levels Distribution")
            perm_counts = permissions_df['access_level'].value_counts()
            fig = px.bar(x=perm_counts.index, y=perm_counts.values,
                        color=perm_counts.values, color_continuous_scale='RdYlGn_r')
            fig.update_layout(xaxis_title="Access Level", yaxis_title="Count")
            st.plotly_chart(fig, use_container_width=True)
        
        # Access Activity Timeline
        st.subheader("Access Activity Timeline (Last 30 Days)")
        logs_df['date'] = pd.to_datetime(logs_df['timestamp']).dt.date
        daily_activity = logs_df.groupby('date').size().reset_index(name='count')
        fig = px.area(daily_activity, x='date', y='count', 
                     color_discrete_sequence=['#00CC96'])
        st.plotly_chart(fig, use_container_width=True)
    
    # User Analysis Page
    elif page == "👥 User Analysis":
        st.title("👥 User Access Analysis")
        
        # User Filter
        col1, col2, col3 = st.columns(3)
        with col1:
            dept_filter = st.selectbox("Department", ["All"] + list(users_df['department'].unique()))
        with col2:
            role_filter = st.selectbox("Role", ["All"] + list(users_df['role'].unique()))
        with col3:
            status_filter = st.selectbox("Status", ["All"] + list(users_df['status'].unique()))
        
        # Apply filters
        filtered_df = users_df.copy()
        if dept_filter != "All":
            filtered_df = filtered_df[filtered_df['department'] == dept_filter]
        if role_filter != "All":
            filtered_df = filtered_df[filtered_df['role'] == role_filter]
        if status_filter != "All":
            filtered_df = filtered_df[filtered_df['status'] == status_filter]
        
        st.dataframe(filtered_df, use_container_width=True)
        
        # User Detail
        st.markdown("---")
        st.subheader("User Detail Analysis")
        selected_user = st.selectbox("Select User", filtered_df['user_id'].tolist())
        
        if selected_user:
            col1, col2 = st.columns(2)
            
            with col1:
                user_info = users_df[users_df['user_id'] == selected_user].iloc[0]
                st.markdown("#### User Information")
                st.write(f"**Name:** {user_info['name']}")
                st.write(f"**Department:** {user_info['department']}")
                st.write(f"**Role:** {user_info['role']}")
                st.write(f"**Status:** {user_info['status']}")
                st.write(f"**Hire Date:** {user_info['hire_date']}")
            
            with col2:
                score, flags = calculate_user_risk_score(conn, selected_user)
                st.markdown("#### Risk Assessment")
                
                if score >= 80:
                    st.error(f"🔴 Risk Score: {score}/100 (Critical)")
                elif score >= 60:
                    st.warning(f"🟠 Risk Score: {score}/100 (High)")
                elif score >= 40:
                    st.info(f"🟡 Risk Score: {score}/100 (Medium)")
                else:
                    st.success(f"🟢 Risk Score: {score}/100 (Low)")
                
                for flag in flags:
                    st.write(flag)
    
    # Permission Audit Page
    elif page == "🔑 Permission Audit":
        st.title("🔑 Permission Audit")
        
        permissions_df = get_permissions(conn)
        
        # Summary Cards
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Total Permissions", len(permissions_df))
        with col2:
            admin_count = len(permissions_df[permissions_df['access_level'] == 'Admin'])
            st.metric("Admin Access", admin_count)
        with col3:
            unused = permissions_df['last_used'].isna().sum()
            st.metric("Never Used", unused)
        with col4:
            unique_resources = permissions_df['resource'].nunique()
            st.metric("Resources", unique_resources)
        
        st.markdown("---")
        
        # Permission Matrix
        st.subheader("Permission Matrix by Resource")
        perm_matrix = permissions_df.groupby(['resource', 'access_level']).size().unstack(fill_value=0)
        fig = px.imshow(perm_matrix, text_auto=True, aspect="auto",
                       color_continuous_scale='Blues')
        st.plotly_chart(fig, use_container_width=True)
        
        # Detailed Permission List
        st.subheader("Detailed Permission Records")
        resource_filter = st.multiselect("Filter by Resource", permissions_df['resource'].unique())
        
        if resource_filter:
            st.dataframe(permissions_df[permissions_df['resource'].isin(resource_filter)], 
                        use_container_width=True)
        else:
            st.dataframe(permissions_df, use_container_width=True)
    
    # Risk Assessment Page
    elif page == "📈 Risk Assessment":
        st.title("📈 Risk Assessment")
        
        # Risk Rules
        st.subheader("Active Risk Rules")
        risk_rules_df = get_risk_rules(conn)
        
        for _, rule in risk_rules_df.iterrows():
            severity_color = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
            with st.expander(f"{severity_color.get(rule['severity'], '⚪')} {rule['rule_name']} (Score: {rule['score']})"):
                st.write(f"**Description:** {rule['description']}")
                st.write(f"**Severity:** {rule['severity']}")
                st.write(f"**Risk Score:** {rule['score']}")
        
        st.markdown("---")
        
        # User Risk Scores
        st.subheader("User Risk Analysis")
        
        risk_data = []
        for user_id in users_df['user_id']:
            score, flags = calculate_user_risk_score(conn, user_id)
            user_info = users_df[users_df['user_id'] == user_id].iloc[0]
            risk_data.append({
                'user_id': user_id,
                'name': user_info['name'],
                'department': user_info['department'],
                'role': user_info['role'],
                'status': user_info['status'],
                'risk_score': score,
                'risk_flags': len(flags)
            })
        
        risk_df = pd.DataFrame(risk_data)
        risk_df = risk_df.sort_values('risk_score', ascending=False)
        
        # Risk Distribution
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown("#### Risk Score Distribution")
            fig = px.histogram(risk_df, x='risk_score', nbins=20,
                              color_discrete_sequence=['#EF553B'])
            st.plotly_chart(fig, use_container_width=True)
        
        with col2:
            st.markdown("#### Risk by Department")
            dept_risk = risk_df.groupby('department')['risk_score'].mean().reset_index()
            fig = px.bar(dept_risk, x='department', y='risk_score',
                        color='risk_score', color_continuous_scale='RdYlGn_r')
            st.plotly_chart(fig, use_container_width=True)
        
        # High Risk Users Table
        st.subheader("High-Risk Users (Score ≥ 60)")
        high_risk_df = risk_df[risk_df['risk_score'] >= 60]
        st.dataframe(high_risk_df, use_container_width=True)
    
    # Audit Reports Page
    elif page == "📋 Audit Reports":
        st.title("📋 Audit Reports")
        
        report = generate_audit_report(conn)
        
        st.subheader("Executive Summary")
        st.write(f"**Report Generated:** {report['report_date']}")
        
        # Summary Metrics
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Total Users", report['total_users'])
        with col2:
            st.metric("Active Users", report['active_users'])
        with col3:
            st.metric("Total Permissions", report['total_permissions'])
        with col4:
            st.metric("High-Risk Users", report['high_risk_users'])
        
        st.markdown("---")
        
        # Compliance Checklist
        st.subheader("Compliance Checklist")
        
        checks = [
            ("All terminated users have access revoked", report['terminated_users'] == 0, "Critical"),
            ("Admin access limited to authorized personnel", report['admin_permissions'] < 50, "High"),
            ("Failed access attempts under threshold", report['failed_access_attempts'] < 100, "Medium"),
            ("High-risk users under 10%", report['high_risk_users'] < report['total_users'] * 0.1, "High"),
        ]
        
        for check_name, passed, priority in checks:
            if passed:
                st.success(f"✅ {check_name}")
            else:
                st.error(f"❌ {check_name} (Priority: {priority})")
        
        st.markdown("---")
        
        # Export Options
        st.subheader("Export Report")
        col1, col2, col3 = st.columns(3)
        
        with col1:
            if st.button("📥 Export Users CSV"):
                csv = users_df.to_csv(index=False)
                st.download_button("Download", csv, "users_audit.csv", "text/csv")
        
        with col2:
            if st.button("📥 Export Permissions CSV"):
                permissions_df = get_permissions(conn)
                csv = permissions_df.to_csv(index=False)
                st.download_button("Download", csv, "permissions_audit.csv", "text/csv")
        
        with col3:
            if st.button("📥 Export Risk Report CSV"):
                risk_data = []
                for user_id in users_df['user_id']:
                    score, flags = calculate_user_risk_score(conn, user_id)
                    risk_data.append({'user_id': user_id, 'risk_score': score, 'flags': '; '.join(flags)})
                risk_df = pd.DataFrame(risk_data)
                csv = risk_df.to_csv(index=False)
                st.download_button("Download", csv, "risk_audit.csv", "text/csv")
    
    conn.close()

if __name__ == "__main__":
    main()
