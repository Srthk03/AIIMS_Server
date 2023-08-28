<?php
namespace RestServices;
$db_params = parse_ini_file( __DIR__ . '"conn.ini', false );
$dbhost = $db_params['hostname'];
$dbuser = $db_params['username'];
$dbpass =  $db_params['password'];
$dbname = $db_params['database'];
$dbname=trim($dbname);
$c= new \mysqli($dbhost, $dbuser , $dbpass, $dbname);