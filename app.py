import sqlite3
import csv
import io
import os
import shutil
from datetime import date, datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, Response, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
import matplotlib.pyplot as plt
import base64
from io import BytesIO

app = Flask(__name__)
app.secret_key = "supersecretkey"

ALLOWED_EXTENSIONS = {'csv'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_db():
    conn = sqlite3.connect("attendance.db")
    conn.row_factory = sqlite3.Row
    return conn

def login_required(role=None):
    def decorator(f):
        @wraps(f)
        def decorated_view(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                return "Unauthorized", 403
            return f(*args, **kwargs)
        return decorated_view
    return decorator

# ============== HOME & AUTH ==============
@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cur.fetchone()
        conn.close()
        
        if user:
            verified = check_password_hash(user["password_hash"], password)
            if verified:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                session["department"] = user["department"]
                if user["role"] == "admin":
                    return redirect(url_for("admin"))
                else:
                    return redirect(url_for("dashboard"))
            else:
                flash("Invalid credentials!", "danger")
        else:
            flash("Invalid credentials!", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out successfully!", "success")
    return redirect(url_for("login"))

# ============== ADMIN ROUTES ==============
@app.route("/admin")
@login_required(role="admin")
def admin():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT a.id, a.date, s.roll_no, s.name, s.year, s.department, a.status, a.reason
        FROM attendance a
        JOIN students s ON a.student_id = s.id
        ORDER BY a.date DESC LIMIT 100
    """)
    records = cur.fetchall()
    conn.close()
    return render_template("admin.html", records=records)

@app.route("/backup_db")
@login_required(role="admin")
def backup_db():
    os.makedirs("backups", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = f"backups/attendance_backup_{timestamp}.db"
    shutil.copy2("attendance.db", backup_file)
    flash(f"✅ Backup created: {backup_file}", "success")
    return redirect(url_for('admin'))

@app.route("/edit_attendance/<int:record_id>", methods=["GET", "POST"])
@login_required(role="admin")
def edit_attendance(record_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT a.id, a.student_id, a.date, a.status, a.reason, s.name, s.department
        FROM attendance a
        JOIN students s ON a.student_id = s.id
        WHERE a.id = ?
    """, (record_id,))
    rec = cur.fetchone()
    if not rec:
        flash("Attendance record not found.", "danger")
        return redirect(url_for("admin"))
    
    if request.method == "POST":
        status = request.form.get("status")
        reason = request.form.get("reason", "")
        cur.execute("""
            UPDATE attendance SET status = ?, reason = ? WHERE id = ?
        """, (status, reason, record_id))
        conn.commit()
        conn.close()
        flash("Attendance updated successfully!", "success")
        return redirect(url_for("admin"))
    
    conn.close()
    return render_template("edit_attendance.html", rec=rec)

@app.route("/delete_attendance/<int:record_id>", methods=["POST"])
@login_required(role="admin")
def delete_attendance(record_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM attendance WHERE id = ?", (record_id,))
    conn.commit()
    conn.close()
    flash("Attendance record deleted.", "success")
    return redirect(url_for("admin"))

# ============== DEPARTMENT ROUTES ==============
@app.route("/dashboard", methods=["GET", "POST"])
@login_required(role="department")
def dashboard():
    dept = session["department"]
    if request.method == "POST":
        date_selected = request.form.get("date")
    else:
        date_selected = request.args.get("date", date.today().isoformat())
    
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM students WHERE department = ?", (dept,))
    students = cur.fetchall()
    
    attendance_map = {}
    if students and date_selected:
        placeholders = ','.join('?' for _ in students)
        params = [date_selected] + [s['id'] for s in students]
        query = f"SELECT student_id, status, reason FROM attendance WHERE date = ? AND student_id IN ({placeholders})"
        cur.execute(query, params)
        for row in cur.fetchall():
            attendance_map[row['student_id']] = {'status': row['status'], 'reason': row['reason']}
    
    if request.method == "POST" and date_selected:
        for student in students:
            student_id = student['id']
            status = request.form.get(f'status_{student_id}')
            reason = request.form.get(f'reason_{student_id}', '')
            if status:
                try:
                    cur.execute("""
                        INSERT INTO attendance (student_id, date, status, reason)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(student_id, date) DO UPDATE SET
                        status=excluded.status,
                        reason=excluded.reason
                    """, (student_id, date_selected, status, reason))
                except sqlite3.IntegrityError:
                    flash(f"⚠️ Error updating attendance for student id {student_id}.", "danger")
        conn.commit()
        flash("Attendance updated successfully!", "success")
        attendance_map.clear()
        cur.execute(query, params)
        for row in cur.fetchall():
            attendance_map[row['student_id']] = {'status': row['status'], 'reason': row['reason']}
    
    conn.close()
    return render_template("attendance.html", students=students, dept=dept, date_selected=date_selected, attendance_map=attendance_map)

@app.route("/add_student", methods=["GET", "POST"])
@login_required(role="department")
def add_student():
    dept = session["department"]
    if request.method == "POST":
        roll_no = request.form["roll_no"]
        name = request.form["name"]
        year = request.form["year"]
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(
                "INSERT INTO students (roll_no, name, year, department) VALUES (?, ?, ?, ?)",
                (roll_no, name, year, dept)
            )
            conn.commit()
            flash("Student added successfully!", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.IntegrityError:
            flash("Roll No already exists! Use a unique Roll No.", "danger")
        finally:
            conn.close()
    return render_template("add_student.html", dept=dept)

@app.route("/manage_students")
@login_required(role="department")
def manage_students():
    dept = session["department"]
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM students WHERE department = ?", (dept,))
    students = cur.fetchall()
    conn.close()
    return render_template("manage_students.html", students=students)

# ============== REPORT & EXPORT ROUTES ==============
@app.route("/report_page", methods=["GET"])
@login_required(role="admin")
def report_page():
    selected_date = request.args.get("date", date.today().isoformat())
    selected_dept = request.args.get("department", "")
    search_query = request.args.get("search", "")
    
    conn = get_db()
    cur = conn.cursor()
    
    cur.execute("SELECT DISTINCT department FROM students ORDER BY department")
    all_departments = [row['department'] for row in cur.fetchall()]
    
    # Build dynamic filters
    params = []
    filters = []
    if selected_dept:
        filters.append("s.department = ?")
        params.append(selected_dept)
    if search_query:
        filters.append("(s.name LIKE ? OR s.roll_no LIKE ?)")
        params.extend([f"%{search_query}%", f"%{search_query}%"])
    
    where_clause = "WHERE " + " AND ".join(filters) if filters else ""
    
    # Counts
    cur.execute(f"SELECT COUNT(*) FROM students s {where_clause}", params)
    total_students = cur.fetchone()[0]
    
    cur.execute(f"""
        SELECT COUNT(*) FROM attendance a 
        JOIN students s ON a.student_id = s.id 
        WHERE a.date = ? AND a.status = 'P' {where_clause}
    """, [selected_date] + params)
    total_present = cur.fetchone()[0]
    
    cur.execute(f"""
        SELECT COUNT(*) FROM attendance a 
        JOIN students s ON a.student_id = s.id 
        WHERE a.date = ? AND a.status = 'A' {where_clause}
    """, [selected_date] + params)
    total_absent = cur.fetchone()[0]
    
    # All students
    cur.execute(f"""
        SELECT roll_no, name, year, department 
        FROM students s {where_clause} 
        ORDER BY department, roll_no
    """, params)
    all_students_list = cur.fetchall()
    
    # Present
    cur.execute(f"""
        SELECT s.roll_no, s.name, s.year, s.department
        FROM attendance a JOIN students s ON a.student_id = s.id
        WHERE a.date = ? AND a.status = 'P' {where_clause}
        ORDER BY s.department, s.roll_no
    """, [selected_date] + params)
    present_students_list = cur.fetchall()
    
    # Absent
    cur.execute(f"""
        SELECT s.roll_no, s.name, s.year, s.department, a.reason
        FROM attendance a JOIN students s ON a.student_id = s.id
        WHERE a.date = ? AND a.status = 'A' {where_clause}
        ORDER BY s.department, s.roll_no
    """, [selected_date] + params)
    absent_students_list = cur.fetchall()
    
    conn.close()
    
    return render_template(
        "report-page.html",
        total_students=total_students, total_present=total_present, total_absent=total_absent,
        selected_date=selected_date, selected_dept=selected_dept,
        all_departments=all_departments, search_query=search_query,
        all_students_list=all_students_list, present_students_list=present_students_list,
        absent_students_list=absent_students_list
    )

@app.route("/export_attendance_csv")
@login_required(role="admin")
def export_attendance_csv():
    selected_date = request.args.get("date", date.today().isoformat())
    selected_dept = request.args.get("department", None)
    status_filter = request.args.get("status", None)
    
    conn = get_db()
    cur = conn.cursor()
    
    params = [selected_date]
    dept_filter = ""
    if selected_dept and selected_dept != "":
        dept_filter = "AND s.department = ?"
        params.append(selected_dept)
    
    status_clause = ""
    if status_filter == 'present':
        status_clause = "AND a.status = 'P'"
    elif status_filter == 'absent':
        status_clause = "AND a.status = 'A'"
    
    query = f"""
        SELECT s.roll_no, s.name, s.year, s.department, a.status, a.reason, a.date
        FROM attendance a
        JOIN students s ON a.student_id = s.id
        WHERE a.date = ? {dept_filter} {status_clause}
        ORDER BY s.department, s.name
    """
    cur.execute(query, params)
    rows = cur.fetchall()
    conn.close()
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Roll No', 'Name', 'Year', 'Department', 'Status', 'Reason', 'Date'])
    for row in rows:
        status = 'Present' if row['status'] == 'P' else 'Absent'
        writer.writerow([row['roll_no'], row['name'], row['year'], row['department'], status, row['reason'] or '', row['date']])
    
    return Response(output.getvalue(), mimetype='text/csv',
                    headers={"Content-Disposition": f"attachment;filename=attendance_{selected_date}_{status_filter or 'all'}.csv"})

@app.route("/export_attendance_pdf")
@login_required(role="admin")
def export_attendance_pdf():
    selected_date = request.args.get("date", date.today().isoformat())
    selected_dept = request.args.get("department", None)
    
    conn = get_db()
    cur = conn.cursor()
    
    params = [selected_date]
    dept_filter = ""
    if selected_dept and selected_dept != "":
        dept_filter = "AND s.department = ?"
        params.append(selected_dept)
    
    cur.execute(f"""
        SELECT s.roll_no, s.name, s.year, s.department, a.status, a.reason, a.date
        FROM attendance a
        JOIN students s ON a.student_id = s.id
        WHERE a.date = ? {dept_filter}
        ORDER BY s.department, s.roll_no
    """, params)
    
    rows = cur.fetchall()
    conn.close()
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"attendance_report_{selected_date}_{timestamp}.pdf"
    
    doc = SimpleDocTemplate(filename, pagesize=letter)
    elements = []
    
    styles = getSampleStyleSheet()
    elements.append(Paragraph("📊 ATTENDANCE REPORT", styles['Title']))
    elements.append(Spacer(1, 12))
    elements.append(Paragraph(f"Date: {selected_date}", styles['Heading2']))
    elements.append(Paragraph(f"Department: {selected_dept or 'All Departments'}", styles['Heading2']))
    elements.append(Paragraph(f"Total Records: {len(rows)}", styles['Normal']))
    elements.append(Spacer(1, 24))
    
    data = [['Roll No', 'Name', 'Year', 'Department', 'Status', 'Reason']]
    for row in rows:
        status_display = '✅ Present' if row['status'] == 'P' else '❌ Absent'
        data.append([
            row['roll_no'], 
            row['name'], 
            row['year'], 
            row['department'], 
            status_display, 
            row['reason'] or 'N/A'
        ])
    
    table = Table(data)
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey])
    ]))
    
    elements.append(table)
    elements.append(Spacer(1, 24))
    elements.append(Paragraph("Generated by Attendance Management System", styles['Italic']))
    elements.append(Paragraph(f"Report generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    
    doc.build(elements)
    
    return send_file(filename, as_attachment=True, download_name=filename)

@app.route("/attendance_chart")
@login_required(role="admin")
def attendance_chart():
    selected_date = request.args.get("date", date.today().isoformat())
    selected_dept = request.args.get("department", None)
    
    conn = get_db()
    cur = conn.cursor()
    
    params = [selected_date]
    dept_filter = ""
    if selected_dept:
        dept_filter = "AND s.department = ?"
        params.append(selected_dept)
    
    cur.execute(f"SELECT COUNT(*) FROM attendance a JOIN students s ON a.student_id = s.id WHERE a.date = ? AND a.status = 'P' {dept_filter}", params)
    total_present = cur.fetchone()[0]
    
    cur.execute(f"SELECT COUNT(*) FROM attendance a JOIN students s ON a.student_id = s.id WHERE a.date = ? AND a.status = 'A' {dept_filter}", params)
    total_absent = cur.fetchone()[0]
    conn.close()
    
    plt.figure(figsize=(10, 6))
    plt.pie([total_present, total_absent], labels=['Present ✅', 'Absent ❌'], 
            autopct='%1.1f%%', colors=['#28a745', '#dc3545'], startangle=90)
    plt.title(f'Attendance Summary - {selected_date}', fontsize=16, fontweight='bold')
    
    img = BytesIO()
    plt.savefig(img, format='png', bbox_inches='tight')
    img.seek(0)
    plot_url = base64.b64encode(img.getvalue()).decode()
    plt.close()
    
    return render_template('chart.html', plot_url=plot_url, selected_date=selected_date)

# ============== STUDENT IMPORT ROUTE ==============
@app.route('/import_students', methods=['GET', 'POST'])
@login_required(role='admin')
def import_students():
    if request.method == 'POST':
        file = request.files.get('file')
        if not file or not allowed_file(file.filename):
            flash("Please upload a valid CSV file.", "danger")
            return redirect(request.url)
        filename = secure_filename(file.filename)
        os.makedirs("uploads", exist_ok=True)
        filepath = os.path.join("uploads", filename)
        file.save(filepath)
        inserted = 0
        with open(filepath, newline='') as csvfile:
            reader = csv.DictReader(csvfile)
            conn = get_db()
            cur = conn.cursor()
            for row in reader:
                try:
                    cur.execute(
                        "INSERT INTO students (roll_no, name, year, department) VALUES (?, ?, ?, ?)",
                        (row['roll_no'], row['name'], row['year'], row['department'])
                    )
                    inserted += 1
                except sqlite3.IntegrityError:
                    pass
            conn.commit()
            conn.close()
        flash(f"Successfully imported {inserted} students!", "success")
        return redirect(url_for('admin'))
    return render_template('import_students.html')

# ============== RUN APP ==============
if __name__ == "__main__":
    from models import init_db
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
