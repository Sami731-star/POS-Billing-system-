import express from 'express';
import { createServer as createViteServer } from 'vite';
import path from 'path';
import { fileURLToPath } from 'url';
import Database from 'better-sqlite3';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import multer from 'multer';
import cors from 'cors';
import fs from 'fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const db = new Database('shop.db');

// Initialize Database
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT DEFAULT 'user',
    security_question TEXT,
    security_answer TEXT
  );

  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    code TEXT UNIQUE,
    category TEXT,
    size TEXT,
    color TEXT,
    image TEXT,
    stock INTEGER DEFAULT 0,
    buy_price REAL,
    sell_price REAL,
    parent_id INTEGER,
    FOREIGN KEY(parent_id) REFERENCES products(id)
  );

  CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_name TEXT,
    customer_phone TEXT,
    customer_address TEXT,
    discount REAL DEFAULT 0,
    delivery_charge REAL DEFAULT 0,
    total REAL,
    status TEXT DEFAULT 'Pending',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    closed_at DATETIME
  );

  CREATE TABLE IF NOT EXISTS invoice_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    invoice_id INTEGER,
    product_id INTEGER,
    variant_id INTEGER,
    quantity INTEGER,
    price REAL,
    buy_price REAL,
    FOREIGN KEY(invoice_id) REFERENCES invoices(id),
    FOREIGN KEY(product_id) REFERENCES products(id)
  );

  CREATE TABLE IF NOT EXISTS daily_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date TEXT UNIQUE,
    total_orders INTEGER,
    paid_orders INTEGER,
    pending_orders INTEGER,
    returned_orders INTEGER,
    total_revenue REAL,
    total_profit REAL,
    closed_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
  );

  PRAGMA table_info(users);
`);

// Check if parent_id column exists
const productColumns = db.prepare("PRAGMA table_info(products)").all() as any[];
const hasParentId = productColumns.some(col => col.name === 'parent_id');
if (!hasParentId) {
  console.log('Adding parent_id column to products table');
  db.exec('ALTER TABLE products ADD COLUMN parent_id INTEGER');
}

// Check if variant_id column exists
const invoiceItemColumns = db.prepare("PRAGMA table_info(invoice_items)").all() as any[];
const hasVariantId = invoiceItemColumns.some(col => col.name === 'variant_id');
if (!hasVariantId) {
  console.log('Adding variant_id column to invoice_items table');
  db.exec('ALTER TABLE invoice_items ADD COLUMN variant_id INTEGER');
}

const hasBuyPriceInItems = invoiceItemColumns.some(col => col.name === 'buy_price');
if (!hasBuyPriceInItems) {
  console.log('Adding buy_price column to invoice_items table');
  db.exec('ALTER TABLE invoice_items ADD COLUMN buy_price REAL');
}

// Check if report_id column exists in invoices
const invoiceColumns = db.prepare("PRAGMA table_info(invoices)").all() as any[];
const hasReportId = invoiceColumns.some(col => col.name === 'report_id');
if (!hasReportId) {
  console.log('Adding report_id column to invoices table');
  db.exec('ALTER TABLE invoices ADD COLUMN report_id INTEGER');
}

const userColumns = db.prepare("PRAGMA table_info(users)").all() as any[];
const hasSecurityQuestion = userColumns.some(col => col.name === 'security_question');
if (!hasSecurityQuestion) {
  console.log('Adding security_question and security_answer columns to users table');
  db.exec('ALTER TABLE users ADD COLUMN security_question TEXT');
  db.exec('ALTER TABLE users ADD COLUMN security_answer TEXT');
}

const hasCustomerAddress = invoiceColumns.some(col => col.name === 'customer_address');
if (!hasCustomerAddress) {
  console.log('Adding customer_address column to invoices table');
  db.exec('ALTER TABLE invoices ADD COLUMN customer_address TEXT');
}

// Create default admin if not exists
const adminExists = db.prepare('SELECT * FROM users WHERE username = ?').get('admin');
if (!adminExists) {
  const hashedPassword = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT INTO users (username, password, role) VALUES (?, ?, ?)').run('admin', hashedPassword, 'admin');
} else {
  // Force reset admin password to admin123 as requested
  console.log('Forcing admin password reset to admin123');
  const hashedPassword = bcrypt.hashSync('admin123', 10);
  db.prepare('UPDATE users SET password = ? WHERE username = ?').run(hashedPassword, 'admin');
}

// Initialize action_password if not exists
const actionPassword = db.prepare('SELECT * FROM settings WHERE key = ?').get('action_password');
if (!actionPassword) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('action_password', 'admin223344');
}

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(session({
  secret: 'luxe-thread-secret',
  resave: false,
  saveUninitialized: false,
  cookie: { 
    secure: true,
    sameSite: 'none',
    httpOnly: true
  }
}));

// Multer for image uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = './uploads';
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    cb(null, Date.now() + path.extname(file.originalname));
  }
});
const upload = multer({ storage });

// API Routes
app.post('/api/auth/login', (req: any, res) => {
  const { username, password } = req.body;
  console.log('Login request:', { username });
  const user: any = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (user && bcrypt.compareSync(password, user.password)) {
    req.session.userId = user.id;
    req.session.username = user.username;
    console.log('Login successful:', { userId: user.id });
    res.json({ success: true, user: { id: user.id, username: user.username } });
  } else {
    console.error('Login failed:', { username, userFound: !!user });
    res.status(401).json({ success: false, message: 'Invalid credentials' });
  }
});

app.post('/api/auth/logout', (req: any, res) => {
  req.session.destroy(() => {
    res.json({ success: true });
  });
});

app.get('/api/auth/me', (req: any, res) => {
  if (req.session.userId) {
    res.json({ authenticated: true, user: { id: req.session.userId, username: req.session.username } });
  } else {
    res.json({ authenticated: false });
  }
});

// Settings Endpoints
app.get('/api/settings/password', (req, res) => {
  const password = db.prepare('SELECT value FROM settings WHERE key = ?').get('action_password') as any;
  res.json({ password: password?.value });
});

app.post('/api/settings/password', (req, res) => {
  const { oldPassword, newPassword } = req.body;
  const current = db.prepare('SELECT value FROM settings WHERE key = ?').get('action_password') as any;
  
  if (current.value !== oldPassword) {
    return res.status(400).json({ success: false, message: 'Current password incorrect' });
  }
  
  db.prepare('UPDATE settings SET value = ? WHERE key = ?').run(newPassword, 'action_password');
  res.json({ success: true });
});

app.post('/api/settings/verify-password', (req, res) => {
  const { password } = req.body;
  const current = db.prepare('SELECT value FROM settings WHERE key = ?').get('action_password') as any;
  
  if (current.value === password) {
    res.json({ success: true });
  } else {
    res.status(400).json({ success: false, message: 'Incorrect password' });
  }
});

// Products
app.get('/api/products', (req, res) => {
  const mainProducts = db.prepare('SELECT * FROM products WHERE parent_id IS NULL').all() as any[];
  const allProducts = mainProducts.map(product => {
    const variants = db.prepare('SELECT * FROM products WHERE parent_id = ?').all(product.id);
    return { ...product, variants };
  });
  res.json(allProducts);
});

app.post('/api/products', upload.single('image'), (req: any, res) => {
  const { name, category, buy_price, sell_price, variants } = req.body;
  const image = req.file ? `/uploads/${req.file.filename}` : '';
  
  const parsedVariants = typeof variants === 'string' ? JSON.parse(variants) : variants;

  try {
    const transaction = db.transaction(() => {
      // Insert main product
      const result = db.prepare('INSERT INTO products (name, category, image, buy_price, sell_price) VALUES (?, ?, ?, ?, ?)').run(
        name, category, image, buy_price, sell_price
      );
      const productId = result.lastInsertRowid;

      // Insert variants
      if (parsedVariants && Array.isArray(parsedVariants)) {
        const insertVariant = db.prepare('INSERT INTO products (name, code, category, size, color, image, stock, buy_price, sell_price, parent_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        parsedVariants.forEach((v: any) => {
          insertVariant.run(name, v.code, category, v.size, v.color, image, v.stock, buy_price, sell_price, productId);
        });
      }
    });

    transaction();
    res.json({ success: true });
  } catch (error: any) {
    console.error('Error creating product:', error);
    res.status(400).json({ success: false, message: error.message });
  }
});

app.put('/api/products/:id', upload.single('image'), (req: any, res) => {
  const { id } = req.params;
  const { name, category, buy_price, sell_price, variants } = req.body;
  const image = req.file ? `/uploads/${req.file.filename}` : undefined;
  
  const parsedVariants = typeof variants === 'string' ? JSON.parse(variants) : variants;

  try {
    const transaction = db.transaction(() => {
      // Update main product
      let query = 'UPDATE products SET name=?, category=?, buy_price=?, sell_price=?';
      let params = [name, category, buy_price, sell_price];
      
      if (image) {
        query += ', image=?';
        params.push(image);
      }
      
      query += ' WHERE id=?';
      params.push(id);
      db.prepare(query).run(...params);

      // Handle variants
      if (parsedVariants && Array.isArray(parsedVariants)) {
        // Simple approach: delete old variants and insert new ones
        // Or better: update existing ones and insert new ones
        // For simplicity in this demo, we'll delete and re-insert variants that are not in the new list
        const existingVariants = db.prepare('SELECT id FROM products WHERE parent_id = ?').all(id) as any[];
        const newVariantIds = parsedVariants.filter(v => v.id).map(v => v.id);
        
        // Delete removed variants
        existingVariants.forEach(v => {
          if (!newVariantIds.includes(v.id)) {
            db.prepare('DELETE FROM products WHERE id = ?').run(v.id);
          }
        });

        const insertVariant = db.prepare('INSERT INTO products (name, code, category, size, color, image, stock, buy_price, sell_price, parent_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        const updateVariant = db.prepare('UPDATE products SET code=?, size=?, color=?, stock=? WHERE id=?');

        parsedVariants.forEach((v: any) => {
          if (v.id) {
            // Get existing image if no new image uploaded
            let variantImage = image;
            if (!variantImage) {
              const existing = db.prepare('SELECT image FROM products WHERE id = ?').get(v.id) as any;
              variantImage = existing?.image || '';
            }
            
            db.prepare('UPDATE products SET name=?, category=?, buy_price=?, sell_price=?, image=?, code=?, size=?, color=?, stock=? WHERE id=?').run(
              name, category, buy_price, sell_price, variantImage, v.code, v.size, v.color, v.stock, v.id
            );
          } else {
            insertVariant.run(name, v.code, category, v.size, v.color, image || '', v.stock, buy_price, sell_price, id);
          }
        });
      }
    });

    transaction();
    res.json({ success: true });
  } catch (error: any) {
    console.error('Error updating product:', error);
    res.status(400).json({ success: false, message: error.message });
  }
});

app.delete('/api/products/:id', (req, res) => {
  const { id } = req.params;
  try {
    const transaction = db.transaction(() => {
      // Delete variants first
      db.prepare('DELETE FROM products WHERE parent_id = ?').run(id);
      // Delete main product
      db.prepare('DELETE FROM products WHERE id = ?').run(id);
    });
    transaction();
    res.json({ success: true });
  } catch (error: any) {
    res.status(400).json({ success: false, message: error.message });
  }
});

// Billing
app.post('/api/invoices', (req, res) => {
  const { customer_name, customer_phone, customer_address, discount, delivery_charge, items } = req.body;
  
  const transaction = db.transaction(() => {
    let total = 0;
    items.forEach((item: any) => {
      total += item.price * item.quantity;
    });
    total = total - (total * (discount / 100)) + parseFloat(delivery_charge);

    const info = db.prepare('INSERT INTO invoices (customer_name, customer_phone, customer_address, discount, delivery_charge, total) VALUES (?, ?, ?, ?, ?, ?)').run(
      customer_name, customer_phone, customer_address, discount, delivery_charge, total
    );
    const invoiceId = info.lastInsertRowid;

    items.forEach((item: any) => {
      // Check stock before processing
      const product = db.prepare('SELECT stock, name, size, color, buy_price FROM products WHERE id = ?').get(item.variant_id) as any;
      if (!product) {
        throw new Error(`Product not found: ${item.name}`);
      }
      if (product.stock < item.quantity) {
        throw new Error(`Out of stock: ${product.name} (${product.size}/${product.color}) only has ${product.stock} items left.`);
      }

      db.prepare('INSERT INTO invoice_items (invoice_id, product_id, variant_id, quantity, price, buy_price) VALUES (?, ?, ?, ?, ?, ?)').run(
        invoiceId, item.product_id, item.variant_id, item.quantity, item.price, product.buy_price
      );
      // Update stock of the specific variant
      db.prepare('UPDATE products SET stock = stock - ? WHERE id = ?').run(item.quantity, item.variant_id);
    });

    return invoiceId;
  });

  try {
    const invoiceId = transaction();
    res.json({ success: true, invoiceId });
  } catch (error: any) {
    res.status(400).json({ success: false, message: error.message });
  }
});

app.get('/api/invoices', (req, res) => {
  const { report_id } = req.query;
  let query = 'SELECT * FROM invoices';
  let params = [];
  
  if (report_id) {
    query += ' WHERE report_id = ?';
    params.push(report_id);
  } else {
    query += ' WHERE report_id IS NULL';
  }
  
  query += ' ORDER BY created_at DESC';
  const invoices = db.prepare(query).all(...params);
  res.json(invoices);
});

app.get('/api/invoices/:id', (req, res) => {
  const invoice = db.prepare('SELECT * FROM invoices WHERE id = ?').get(req.params.id);
  const items = db.prepare(`
    SELECT ii.*, p.name, p.code, p.size, p.color 
    FROM invoice_items ii 
    JOIN products p ON ii.variant_id = p.id 
    WHERE ii.invoice_id = ?
  `).all(req.params.id);
  res.json({ ...invoice, items });
});

app.patch('/api/invoices/:id/status', (req, res) => {
  const { status } = req.body;
  const { id } = req.params;

  try {
    const currentInvoice = db.prepare('SELECT status FROM invoices WHERE id = ?').get(id) as any;
    if (!currentInvoice) {
      return res.status(404).json({ success: false, message: 'Invoice not found' });
    }

    const transaction = db.transaction(() => {
      // If moving TO Returned from something else, add stock back
      if (status === 'Returned' && currentInvoice.status !== 'Returned') {
        const items: any = db.prepare('SELECT * FROM invoice_items WHERE invoice_id = ?').all(id);
        items.forEach((item: any) => {
          db.prepare('UPDATE products SET stock = stock + ? WHERE id = ?').run(item.quantity, item.variant_id || item.product_id);
        });
      } 
      // If moving FROM Returned to something else, deduct stock again
      else if (currentInvoice.status === 'Returned' && status !== 'Returned') {
        const items: any = db.prepare('SELECT * FROM invoice_items WHERE invoice_id = ?').all(id);
        items.forEach((item: any) => {
          // Check stock before deducting
          const product = db.prepare('SELECT stock, name FROM products WHERE id = ?').get(item.variant_id || item.product_id) as any;
          if (product.stock < item.quantity) {
            throw new Error(`Cannot restore invoice. ${product.name} is out of stock.`);
          }
          db.prepare('UPDATE products SET stock = stock - ? WHERE id = ?').run(item.quantity, item.variant_id || item.product_id);
        });
      }
      
      db.prepare('UPDATE invoices SET status = ? WHERE id = ?').run(status, id);

      // If invoice is archived, update the daily report stats
      const invoice = db.prepare('SELECT report_id FROM invoices WHERE id = ?').get(id) as any;
      if (invoice.report_id) {
        updateReportStats(invoice.report_id);
      }
    });

    transaction();
    res.json({ success: true });
  } catch (error: any) {
    res.status(400).json({ success: false, message: error.message });
  }
});

// Helper to update report stats
function updateReportStats(reportId: number) {
  const invoices = db.prepare('SELECT * FROM invoices WHERE report_id = ?').all(reportId) as any[];
  
  let totalOrders = invoices.length;
  let paidOrders = invoices.filter(i => i.status === 'Paid').length;
  let pendingOrders = invoices.filter(i => i.status === 'Pending').length;
  let returnedOrders = invoices.filter(i => i.status === 'Returned').length;
  
  let totalRevenue = 0;
  let totalProfit = 0;
  
  invoices.forEach(invoice => {
    if (invoice.status !== 'Returned') {
      totalRevenue += (invoice.total - invoice.delivery_charge);
      
      const items = db.prepare('SELECT quantity, price, buy_price FROM invoice_items WHERE invoice_id = ?').all(invoice.id) as any[];
      items.forEach(item => {
        totalProfit += (item.price - (item.buy_price || 0)) * item.quantity;
      });
    }
  });
  
  db.prepare(`
    UPDATE daily_reports 
    SET total_orders = ?, paid_orders = ?, pending_orders = ?, returned_orders = ?, total_revenue = ?, total_profit = ?
    WHERE id = ?
  `).run(totalOrders, paidOrders, pendingOrders, returnedOrders, totalRevenue, totalProfit, reportId);
}

// Reports
app.get('/api/reports/daily', (req, res) => {
  const date = req.query.date || new Date().toISOString().split('T')[0];
  const startOfDay = `${date} 00:00:00`;
  const endOfDay = `${date} 23:59:59`;

  const totalOrders = db.prepare('SELECT COUNT(*) as count FROM invoices WHERE report_id IS NULL AND created_at BETWEEN ? AND ?').get(startOfDay, endOfDay) as any;
  const paidOrders = db.prepare("SELECT COUNT(*) as count FROM invoices WHERE report_id IS NULL AND status = 'Paid' AND created_at BETWEEN ? AND ?").get(startOfDay, endOfDay) as any;
  const pendingOrders = db.prepare("SELECT COUNT(*) as count FROM invoices WHERE report_id IS NULL AND status = 'Pending' AND created_at BETWEEN ? AND ?").get(startOfDay, endOfDay) as any;
  const returnedOrders = db.prepare("SELECT COUNT(*) as count FROM invoices WHERE report_id IS NULL AND status = 'Returned' AND created_at BETWEEN ? AND ?").get(startOfDay, endOfDay) as any;
  
  const revenue = db.prepare("SELECT SUM(total - delivery_charge) as total FROM invoices WHERE report_id IS NULL AND status != 'Returned' AND created_at BETWEEN ? AND ?").get(startOfDay, endOfDay) as any;
  const returnedAmount = db.prepare("SELECT SUM(total) as total FROM invoices WHERE report_id IS NULL AND status = 'Returned' AND created_at BETWEEN ? AND ?").get(startOfDay, endOfDay) as any;
  
  const profitQuery = `
    SELECT SUM((ii.price - ii.buy_price) * ii.quantity) as profit
    FROM invoice_items ii
    JOIN invoices i ON ii.invoice_id = i.id
    WHERE i.report_id IS NULL AND i.status != 'Returned' AND i.created_at BETWEEN ? AND ?
  `;
  const profit = db.prepare(profitQuery).get(startOfDay, endOfDay) as any;

  res.json({
    totalOrders: totalOrders.count,
    paidOrders: paidOrders.count,
    pendingOrders: pendingOrders.count,
    returnedOrders: returnedOrders.count,
    returnedAmount: returnedAmount.total || 0,
    revenue: revenue.total || 0,
    profit: profit.profit || 0
  });
});

app.post('/api/reports/close-day', (req, res) => {
  const { password } = req.body;
  const current = db.prepare('SELECT value FROM settings WHERE key = ?').get('action_password') as any;
  
  if (current.value !== password) {
    return res.status(400).json({ success: false, message: 'Incorrect password' });
  }

  const date = new Date().toISOString().split('T')[0];
  
  try {
    const transaction = db.transaction(() => {
      // Calculate today's stats for current (unarchived) invoices
      const invoices = db.prepare('SELECT * FROM invoices WHERE report_id IS NULL').all() as any[];
      
      if (invoices.length === 0) {
        throw new Error('No invoices to close for today.');
      }

      let totalOrders = invoices.length;
      let paidOrders = invoices.filter(i => i.status === 'Paid').length;
      let pendingOrders = invoices.filter(i => i.status === 'Pending').length;
      let returnedOrders = invoices.filter(i => i.status === 'Returned').length;
      
      let totalRevenue = 0;
      let totalProfit = 0;
      
      invoices.forEach(invoice => {
        if (invoice.status !== 'Returned') {
          totalRevenue += (invoice.total - invoice.delivery_charge);
          
          const items = db.prepare('SELECT quantity, price, buy_price FROM invoice_items WHERE invoice_id = ?').all(invoice.id) as any[];
          items.forEach(item => {
            totalProfit += (item.price - (item.buy_price || 0)) * item.quantity;
          });
        }
      });

      // Insert into daily_reports
      const result = db.prepare(`
        INSERT INTO daily_reports (date, total_orders, paid_orders, pending_orders, returned_orders, total_revenue, total_profit)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(date, totalOrders, paidOrders, pendingOrders, returnedOrders, totalRevenue, totalProfit);
      
      const reportId = result.lastInsertRowid;

      // Archive invoices
      db.prepare('UPDATE invoices SET report_id = ?, closed_at = CURRENT_TIMESTAMP WHERE report_id IS NULL').run(reportId);
      
      return reportId;
    });

    transaction();
    res.json({ success: true });
  } catch (error: any) {
    console.error('Error closing day:', error);
    res.status(400).json({ success: false, message: error.message });
  }
});

app.get('/api/reports/history', (req, res) => {
  const reports = db.prepare('SELECT * FROM daily_reports ORDER BY date DESC').all();
  res.json(reports);
});

app.get('/api/reports/history/:id', (req, res) => {
  const report = db.prepare('SELECT * FROM daily_reports WHERE id = ?').get(req.params.id);
  res.json(report);
});

app.get('/api/reports/pending-alert', (req, res) => {
  const pending = db.prepare("SELECT COUNT(*) as count FROM invoices WHERE report_id IS NOT NULL AND status = 'Pending'").get() as any;
  res.json({ hasPending: pending.count > 0, count: pending.count });
});

app.post('/api/reports/restore-day/:id', (req, res) => {
  const { id } = req.params;
  const { password } = req.body;
  const current = db.prepare('SELECT value FROM settings WHERE key = ?').get('action_password') as any;
  
  if (current.value !== password) {
    return res.status(400).json({ success: false, message: 'Incorrect password' });
  }

  try {
    const transaction = db.transaction(() => {
      // Check if report exists
      const report = db.prepare('SELECT * FROM daily_reports WHERE id = ?').get(id);
      if (!report) {
        throw new Error('Report not found');
      }

      // Restore invoices
      db.prepare('UPDATE invoices SET report_id = NULL, closed_at = NULL WHERE report_id = ?').run(id);
      
      // Delete report entry
      db.prepare('DELETE FROM daily_reports WHERE id = ?').run(id);
    });

    transaction();
    res.json({ success: true });
  } catch (error: any) {
    console.error('Error restoring day:', error);
    res.status(400).json({ success: false, message: error.message });
  }
});

app.get('/api/reports/monthly', (req, res) => {
  const month = req.query.month || new Date().toISOString().slice(0, 7); // YYYY-MM
  const startOfMonth = `${month}-01 00:00:00`;
  const endOfMonth = `${month}-31 23:59:59`;

  const productsAdded = db.prepare('SELECT COUNT(*) as count FROM products').get() as any; // Total products in system
  const soldProducts = db.prepare(`
    SELECT SUM(ii.quantity) as count 
    FROM invoice_items ii 
    JOIN invoices i ON ii.invoice_id = i.id 
    WHERE i.status != 'Returned' AND i.created_at BETWEEN ? AND ?
  `).get(startOfMonth, endOfMonth) as any;
  
  const currentStock = db.prepare('SELECT SUM(stock) as total FROM products').get() as any;
  const revenue = db.prepare("SELECT SUM(total - delivery_charge) as total FROM invoices WHERE status != 'Returned' AND created_at BETWEEN ? AND ?").get(startOfMonth, endOfMonth) as any;
  const returnedAmount = db.prepare("SELECT SUM(total) as total FROM invoices WHERE status = 'Returned' AND created_at BETWEEN ? AND ?").get(startOfMonth, endOfMonth) as any;
  
  const profitQuery = `
    SELECT SUM((ii.price - p.buy_price) * ii.quantity) as profit
    FROM invoice_items ii
    JOIN invoices i ON ii.invoice_id = i.id
    JOIN products p ON ii.product_id = p.id
    WHERE i.status != 'Returned' AND i.created_at BETWEEN ? AND ?
  `;
  const profit = db.prepare(profitQuery).get(startOfMonth, endOfMonth) as any;

  res.json({
    productsAdded: productsAdded.count,
    soldProducts: soldProducts.count || 0,
    currentStock: currentStock.total || 0,
    revenue: revenue.total || 0,
    profit: profit.profit || 0,
    returnedAmount: returnedAmount.total || 0
  });
});

// Update Username
app.post('/api/auth/update-username', (req: any, res) => {
  const { currentPassword, newUsername } = req.body;
  const userId = req.session.userId;

  if (!userId) {
    return res.status(401).json({ message: 'Unauthorized' });
  }

  const user: any = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  if (user && bcrypt.compareSync(currentPassword, user.password)) {
    try {
      db.prepare('UPDATE users SET username = ? WHERE id = ?').run(newUsername, userId);
      req.session.username = newUsername;
      res.json({ success: true, message: 'Username updated successfully' });
    } catch (err: any) {
      if (err.message.includes('UNIQUE constraint failed')) {
        res.status(400).json({ success: false, message: 'Username already exists' });
      } else {
        res.status(500).json({ success: false, message: 'Internal server error' });
      }
    }
  } else {
    res.status(401).json({ success: false, message: 'Incorrect password' });
  }
});

// Update Security Question
app.post('/api/auth/update-security-question', (req: any, res) => {
  const { currentPassword, question, answer } = req.body;
  const userId = req.session.userId;

  if (!userId) {
    return res.status(401).json({ message: 'Unauthorized' });
  }

  const user: any = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  if (user && bcrypt.compareSync(currentPassword, user.password)) {
    const hashedAnswer = bcrypt.hashSync(answer.toLowerCase().trim(), 10);
    db.prepare('UPDATE users SET security_question = ?, security_answer = ? WHERE id = ?').run(question, hashedAnswer, userId);
    res.json({ success: true, message: 'Security question updated successfully' });
  } else {
    res.status(401).json({ success: false, message: 'Incorrect password' });
  }
});

// Forgot Password - Get Question
app.get('/api/auth/forgot-password/question', (req, res) => {
  const { username } = req.query;
  const user: any = db.prepare('SELECT security_question FROM users WHERE username = ?').get(username);
  
  if (user) {
    if (user.security_question) {
      res.json({ success: true, question: user.security_question });
    } else {
      res.status(400).json({ success: false, message: 'Security question not set for this user' });
    }
  } else {
    res.status(404).json({ success: false, message: 'User not found' });
  }
});

// Forgot Password - Reset
app.post('/api/auth/forgot-password/reset', (req, res) => {
  const { username, answer, newPassword } = req.body;
  const user: any = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  if (user && user.security_answer) {
    if (bcrypt.compareSync(answer.toLowerCase().trim(), user.security_answer)) {
      const hashedNewPassword = bcrypt.hashSync(newPassword, 10);
      db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hashedNewPassword, user.id);
      res.json({ success: true, message: 'Password reset successfully' });
    } else {
      res.status(401).json({ success: false, message: 'Incorrect answer' });
    }
  } else {
    res.status(404).json({ success: false, message: 'User not found or security question not set' });
  }
});

// Update Password
app.post('/api/auth/update-password', (req: any, res) => {
  const { currentPassword, newPassword } = req.body;
  const userId = req.session.userId;
  console.log('Update login password request:', { userId, hasCurrentPassword: !!currentPassword });

  if (!userId) {
    console.error('Unauthorized: No session userId');
    return res.status(401).json({ message: 'Unauthorized' });
  }

  const user: any = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  if (user && bcrypt.compareSync(currentPassword, user.password)) {
    const hashedNewPassword = bcrypt.hashSync(newPassword, 10);
    db.prepare('UPDATE users SET password = ? WHERE id = ?').run(hashedNewPassword, userId);
    res.json({ success: true, message: 'Login password updated successfully' });
  } else {
    console.error('Unauthorized: Password mismatch or user not found', { userFound: !!user });
    res.status(401).json({ success: false, message: 'Unauthorized' });
  }
});

// Vite middleware
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
