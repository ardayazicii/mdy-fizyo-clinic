// server.js - Main Backend Server
// Install: npm install express mongoose bcryptjs jsonwebtoken cors dotenv

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();

// Middleware
app.use(express.json());
app.use(cors());

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/mdyfizyo', {
  useNewUrlParser: true,
  useUnifiedTopology: true
});

// ============ SCHEMAS ============

// User Schema
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['admin', 'therapist', 'patient'], default: 'patient' },
  name: { type: String, required: true },
  phone: String,
  createdAt: { type: Date, default: Date.now }
});

// Patient Schema
const patientSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  name: { type: String, required: true },
  email: String,
  phone: String,
  dateOfBirth: Date,
  address: String,
  medicalHistory: String,
  notes: String,
  createdAt: { type: Date, default: Date.now }
});

// Therapist Schema
const therapistSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  name: { type: String, required: true },
  specialization: String,
  education: String,
  experience: Number,
  workingHours: {
    monday: { start: String, end: String },
    tuesday: { start: String, end: String },
    wednesday: { start: String, end: String },
    thursday: { start: String, end: String },
    friday: { start: String, end: String },
    saturday: { start: String, end: String },
    sunday: { start: String, end: String }
  },
  photo: String,
  createdAt: { type: Date, default: Date.now }
});

// Appointment Schema
const appointmentSchema = new mongoose.Schema({
  patientId: { type: mongoose.Schema.Types.ObjectId, ref: 'Patient', required: true },
  therapistId: { type: mongoose.Schema.Types.ObjectId, ref: 'Therapist', required: true },
  treatment: { type: String, required: true },
  date: { type: Date, required: true },
  time: { type: String, required: true },
  status: { 
    type: String, 
    enum: ['pending', 'confirmed', 'cancelled', 'completed'], 
    default: 'pending' 
  },
  notes: String,
  reminderSent: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

// Treatment Schema
const treatmentSchema = new mongoose.Schema({
  name: { type: String, required: true },
  description: String,
  price: Number,
  duration: Number,
  icon: String,
  active: { type: Boolean, default: true }
});

// Models
const User = mongoose.model('User', userSchema);
const Patient = mongoose.model('Patient', patientSchema);
const Therapist = mongoose.model('Therapist', therapistSchema);
const Appointment = mongoose.model('Appointment', appointmentSchema);
const Treatment = mongoose.model('Treatment', treatmentSchema);

// ============ MIDDLEWARE ============

// Auth Middleware
const authMiddleware = async (req, res, next) => {
  try {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) throw new Error();
    
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key');
    const user = await User.findById(decoded.userId);
    
    if (!user) throw new Error();
    
    req.user = user;
    req.token = token;
    next();
  } catch (error) {
    res.status(401).json({ error: 'Please authenticate' });
  }
};

// Role Check Middleware
const checkRole = (...roles) => {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Access denied' });
    }
    next();
  };
};

// ============ AUTH ROUTES ============

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, name, role } = req.body;
    
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({
      email,
      password: hashedPassword,
      name,
      role: role || 'patient'
    });
    
    await user.save();
    
    // Create patient record if role is patient
    if (user.role === 'patient') {
      await Patient.create({
        userId: user._id,
        name,
        email
      });
    }
    
    const token = jwt.sign(
      { userId: user._id }, 
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '7d' }
    );
    
    res.status(201).json({ 
      user: { 
        id: user._id, 
        email: user.email, 
        name: user.name, 
        role: user.role 
      }, 
      token 
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    const token = jwt.sign(
      { userId: user._id }, 
      process.env.JWT_SECRET || 'your-secret-key',
      { expiresIn: '7d' }
    );
    
    res.json({ 
      user: { 
        id: user._id, 
        email: user.email, 
        name: user.name, 
        role: user.role 
      }, 
      token 
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Get Current User
app.get('/api/auth/me', authMiddleware, async (req, res) => {
  res.json({ 
    user: { 
      id: req.user._id, 
      email: req.user.email, 
      name: req.user.name, 
      role: req.user.role 
    } 
  });
});

// ============ PATIENT ROUTES ============

// Get All Patients (Admin/Therapist only)
app.get('/api/patients', authMiddleware, checkRole('admin', 'therapist'), async (req, res) => {
  try {
    const patients = await Patient.find().populate('userId', 'email');
    res.json(patients);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get Single Patient
app.get('/api/patients/:id', authMiddleware, async (req, res) => {
  try {
    const patient = await Patient.findById(req.params.id).populate('userId', 'email');
    if (!patient) {
      return res.status(404).json({ error: 'Patient not found' });
    }
    res.json(patient);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create Patient
app.post('/api/patients', authMiddleware, checkRole('admin', 'therapist'), async (req, res) => {
  try {
    const patient = new Patient(req.body);
    await patient.save();
    res.status(201).json(patient);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Update Patient
app.put('/api/patients/:id', authMiddleware, checkRole('admin', 'therapist'), async (req, res) => {
  try {
    const patient = await Patient.findByIdAndUpdate(
      req.params.id, 
      req.body, 
      { new: true, runValidators: true }
    );
    if (!patient) {
      return res.status(404).json({ error: 'Patient not found' });
    }
    res.json(patient);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Delete Patient
app.delete('/api/patients/:id', authMiddleware, checkRole('admin'), async (req, res) => {
  try {
    const patient = await Patient.findByIdAndDelete(req.params.id);
    if (!patient) {
      return res.status(404).json({ error: 'Patient not found' });
    }
    res.json({ message: 'Patient deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ THERAPIST ROUTES ============

// Get All Therapists
app.get('/api/therapists', async (req, res) => {
  try {
    const therapists = await Therapist.find().populate('userId', 'name email');
    res.json(therapists);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get Single Therapist
app.get('/api/therapists/:id', async (req, res) => {
  try {
    const therapist = await Therapist.findById(req.params.id).populate('userId', 'name email');
    if (!therapist) {
      return res.status(404).json({ error: 'Therapist not found' });
    }
    res.json(therapist);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create Therapist (Admin only)
app.post('/api/therapists', authMiddleware, checkRole('admin'), async (req, res) => {
  try {
    const therapist = new Therapist(req.body);
    await therapist.save();
    res.status(201).json(therapist);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Update Therapist
app.put('/api/therapists/:id', authMiddleware, checkRole('admin', 'therapist'), async (req, res) => {
  try {
    const therapist = await Therapist.findByIdAndUpdate(
      req.params.id, 
      req.body, 
      { new: true, runValidators: true }
    );
    if (!therapist) {
      return res.status(404).json({ error: 'Therapist not found' });
    }
    res.json(therapist);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// ============ APPOINTMENT ROUTES ============

// Get All Appointments
app.get('/api/appointments', authMiddleware, async (req, res) => {
  try {
    let query = {};
    
    // Filter based on role
    if (req.user.role === 'patient') {
      const patient = await Patient.findOne({ userId: req.user._id });
      query.patientId = patient._id;
    } else if (req.user.role === 'therapist') {
      const therapist = await Therapist.findOne({ userId: req.user._id });
      query.therapistId = therapist._id;
    }
    
    const appointments = await Appointment.find(query)
      .populate('patientId', 'name email phone')
      .populate('therapistId', 'name specialization')
      .sort({ date: 1 });
      
    res.json(appointments);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create Appointment
app.post('/api/appointments', async (req, res) => {
  try {
    const appointment = new Appointment(req.body);
    await appointment.save();
    
    // Populate before sending response
    await appointment.populate('patientId', 'name email phone');
    await appointment.populate('therapistId', 'name specialization');
    
    res.status(201).json(appointment);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Update Appointment
app.put('/api/appointments/:id', authMiddleware, async (req, res) => {
  try {
    const appointment = await Appointment.findByIdAndUpdate(
      req.params.id, 
      req.body, 
      { new: true, runValidators: true }
    )
    .populate('patientId', 'name email phone')
    .populate('therapistId', 'name specialization');
    
    if (!appointment) {
      return res.status(404).json({ error: 'Appointment not found' });
    }
    res.json(appointment);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Delete Appointment
app.delete('/api/appointments/:id', authMiddleware, async (req, res) => {
  try {
    const appointment = await Appointment.findByIdAndDelete(req.params.id);
    if (!appointment) {
      return res.status(404).json({ error: 'Appointment not found' });
    }
    res.json({ message: 'Appointment deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ TREATMENT ROUTES ============

// Get All Treatments
app.get('/api/treatments', async (req, res) => {
  try {
    const treatments = await Treatment.find({ active: true });
    res.json(treatments);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create Treatment (Admin only)
app.post('/api/treatments', authMiddleware, checkRole('admin'), async (req, res) => {
  try {
    const treatment = new Treatment(req.body);
    await treatment.save();
    res.status(201).json(treatment);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// ============ DASHBOARD STATS ============

app.get('/api/dashboard/stats', authMiddleware, checkRole('admin', 'therapist'), async (req, res) => {
  try {
    const totalPatients = await Patient.countDocuments();
    const totalAppointments = await Appointment.countDocuments();
    const pendingAppointments = await Appointment.countDocuments({ status: 'pending' });
    const todayAppointments = await Appointment.countDocuments({
      date: {
        $gte: new Date().setHours(0, 0, 0, 0),
        $lt: new Date().setHours(23, 59, 59, 999)
      }
    });
    
    res.json({
      totalPatients,
      totalAppointments,
      pendingAppointments,
      todayAppointments
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============ START SERVER ============

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📊 Database: ${mongoose.connection.name}`);
});