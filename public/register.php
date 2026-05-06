<?php
require_once __DIR__ . '/../app/auth.php';
start_secure_session();
redirect('dashboard.php');
