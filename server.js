// Import required packages
const express = require('express');
const mysql = require('mysql2');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// Create an Express application
const app = express();
const port = 3000;
const JWT_SECRET = 'your-super-secret-key-that-should-be-long-and-random';

app.use(express.json());

const db = mysql.createConnection({
    host: 'localhost', user: 'root', password: 'root', database: 'jogo_bonito_db'
});
db.connect((err) => {
    if (err) { console.error('Error connecting to MySQL database:', err); return; }
    console.log('Connected to MySQL database!');
});

app.get('/', (req, res) => { res.redirect('/login.html'); });
app.use(express.static(path.join(__dirname, '')));

// --- AUTHENTICATION ROUTES ---
app.post('/api/auth/register', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) { return res.status(400).json({ message: 'Username and password are required.' }); }
    const hashedPassword = await bcrypt.hash(password, 10);
    const sqlQuery = 'INSERT INTO users (username, password) VALUES (?, ?)';
    db.query(sqlQuery, [username, hashedPassword], (err, result) => {
        if (err) {
            if (err.code === 'ER_DUP_ENTRY') { return res.status(409).json({ message: 'Username already exists.' }); }
            return res.status(500).json({ message: 'Database error.', error: err });
        }
        res.status(201).json({ message: 'User registered successfully!' });
    });
});
app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    const sqlQuery = 'SELECT * FROM users WHERE username = ?';
    db.query(sqlQuery, [username], async (err, results) => {
        if (err) return res.status(500).json({ message: 'Database error.' });
        if (results.length === 0) return res.status(401).json({ message: 'Invalid username or password.' });
        const user = results[0];
        const isPasswordMatch = await bcrypt.compare(password, user.password);
        if (!isPasswordMatch) return res.status(401).json({ message: 'Invalid username or password.' });
        const token = jwt.sign({ userId: user.id, role: user.role }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ message: 'Logged in successfully!', token: token, role: user.role });
    });
});

// --- PUBLIC PRODUCT ROUTE ---
app.get('/api/products', (req, res) => {
    const sqlQuery = 'SELECT * FROM products';
    db.query(sqlQuery, (err, results) => {
        if (err) return res.status(500).json({ error: 'Database query failed' });
        res.json(results);
    });
});

// --- TOKEN VERIFICATION MIDDLEWARE ---
const verifyToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Access denied.' });
    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) return res.status(403).json({ message: 'Invalid token.' });
        req.user = decoded;
        next();
    });
};

// --- ADMIN ROUTES ---
const verifyAdmin = (req, res, next) => {
    if (req.user.role !== 'admin') return res.status(403).json({ message: 'Access denied.' });
    next();
};
app.post('/api/products', verifyToken, verifyAdmin, (req, res) => {
    const { name, price, image_url, description } = req.body;
    const sqlQuery = 'INSERT INTO products (name, price, image_url, description) VALUES (?, ?, ?, ?)';
    db.query(sqlQuery, [name, price, image_url, description], (err, result) => {
        if (err) return res.status(500).json({ error: 'Failed to add product.' });
        res.status(201).json({ message: 'Product added successfully!', productId: result.insertId });
    });
});
app.delete('/api/products/:id', verifyToken, verifyAdmin, (req, res) => {
    const productId = req.params.id;
    const sqlQuery = 'DELETE FROM products WHERE id = ?';
    db.query(sqlQuery, [productId], (err, result) => {
        if (err) return res.status(500).json({ error: 'Failed to delete product.' });
        if (result.affectedRows === 0) return res.status(404).json({ message: 'Product not found.'});
        res.json({ message: 'Product deleted successfully!' });
    });
});
app.get('/api/admin/orders', verifyToken, verifyAdmin, (req, res) => {
    const sqlQuery = `
        SELECT o.*, u.username 
        FROM orders o 
        JOIN users u ON o.user_id = u.id 
        ORDER BY o.order_date DESC`;
    db.query(sqlQuery, (err, results) => {
        if (err) { return res.status(500).json({ message: 'Failed to fetch orders.' }); }
        res.json(results);
    });
});

// --- CHECKOUT ROUTE ---
app.post('/api/checkout', verifyToken, (req, res) => {
    const { customer_name, address, city, pincode, products, total_price } = req.body;
    const userId = req.user.userId;
    const orderUID = `NS-${Date.now()}-${Math.random().toString(36).substring(2, 6).toUpperCase()}`;
    const productsJson = JSON.stringify(products);
    const sqlQuery = 'INSERT INTO orders (order_uid, user_id, customer_name, address, city, pincode, products, total_price) VALUES (?, ?, ?, ?, ?, ?, ?, ?)';
    db.query(sqlQuery, [orderUID, userId, customer_name, address, city, pincode, productsJson, total_price], (err, result) => {
        if (err) {
            console.error("Error placing order:", err);
            return res.status(500).json({ message: 'Failed to place order.' });
        }
        res.status(201).json({ message: `Order placed successfully! Your Order ID is: ${orderUID}`, orderId: result.insertId, orderUID: orderUID });
    });
});

// --- ***** THIS IS THE ROUTE THAT WAS MISSING ***** ---
app.get('/api/user/orders', verifyToken, (req, res) => {
    const userId = req.user.userId;
    const sqlQuery = 'SELECT * FROM orders WHERE user_id = ? ORDER BY order_date DESC';
    
    db.query(sqlQuery, [userId], (err, results) => {
        if (err) {
            console.error("Error fetching user orders:", err);
            return res.status(500).json({ message: 'Failed to fetch order history.' });
        }
        res.json(results);
    });
});

// --- START THE SERVER ---
app.listen(port, () => {
    console.log(`Server is running at http://localhost:${port}`);
});
