<?php
namespace RestServices;
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Methods: POST");
header("Access-Control-Max-Age: 3600");
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With");

require_once("xss_excl.php");
require_once("RestHandler.php");
require_once("ConnectionService.php");
require_once "vendor/autoload.php";
use \Firebase\JWT\JWT;
$jwt = new JWT();


//$view = "login";
if(isset($_GET["view"]))
    $view = $_GET["view"];

$data = json_decode(file_get_contents("php://input",true)); 
$headers=array();
foreach (getallheaders() as $name => $value) {
    $headers[$name] = $value;
}
$httpMethod=$_SERVER['REQUEST_METHOD'];
$absolutePath=strtolower(urlencode(substr($_SERVER['REQUEST_URI'],0,strrpos($_SERVER['REQUEST_URI'],"?"))));

//$absolutePath='%2fpgservices%2fapi%2faccount%2fregistration';

if(isset($headers) && $headers!=NULL && isset($headers['RequestValidationToken']) && $headers['RequestValidationToken']!=NULL )
{
    $requestvalidationtoken = $headers['RequestValidationToken']; 
    $ip = $_SERVER['REMOTE_ADDR'];
    $restHandler = new RestHandler($c);
    if(is_string($view))
        {
            $functionName=$view;
        }
       switch ($functionName) {

        case "generateOtp":
            if($data->phone_number!=NULL){
                $restHandler->GenOtp($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$exception);
                

            }

        break;

        case "verifyOtp":
            if($data->phone_number!=NULL && $data->otp != NULL){
                $restHandler->VerOtp($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$exception);
                


            }


        



        case "login":
            if($data!=NULL && $data!=false)
            {
                $username = $data->loginid;
                $password = $data->password;
                $restHandler->GenerateAuthenticationDetails($requestvalidationtoken,$username,$password,$httpMethod,$absolutePath,$functionName,$data,false);
            }
            else {
                $restHandler = new RestHandler($c);
                $errorCode=200;
                $errorMessage= "Input Parameter Cannot be Null";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
        }
        break;
        
         case "validatetoken":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                $jwtResult=false;
                $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                if($jwtResult===true)
                {
                    $restHandler->SendSuccessMessage(200, 'Token Validated', false, 'validateJWTToken',$jwtToken , false, false,$jwtToken);
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
        }
                else{
                        $errorCode=200;
                        $errorMessage="JWT Token Verification Failed";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
        }
        break;
        // Part 1 : Get Encrypted Officers Details
        case "getofficerdetails":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                $jwtResult=false;
                $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                if($jwtResult===true)
                {
                    $restHandler->GetUserDetails($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken,$functionName,$jwtToken,false);
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
        }
                else{
                        $errorCode=200;
                        $errorMessage="JWT Token Verification Failed";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
        }
        break;
        
       
         // Part 2 : Get Organisation / Ministry Details
        case "getorganisationdetails":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                $jwtResult=false;
                $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->orgtype)){
                            $orgtype = $data->orgtype;
                        }
                        if(isset($data->orgstatus)){
                            $orgstatus = $data->orgstatus;
                        }
                        if(isset($data->orgmmdmscode)){
                            $orgmmdmscode = $data->orgmmdmscode;
                        }
                        if(isset($data->sectorcode)){
                            $sectorcode = $data->sectorcode;
                        }
                    }else{
                        $orgtype =FALSE; 
                        $orgstatus = FALSE;
                        $orgmmdmscode = FALSE;
                        $sectorcode = FALSE;
                    }
                 $restHandler->GetOrganisationDetails($orgtype,$orgstatus,$orgmmdmscode,$sectorcode,$functionName,json_encode($data),false);      
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
            }
                else{
                        $errorCode=200;
                        $errorMessage="JWT Token Verification Failed";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }

            }
        break;
        // Part 3 : Get Organisation / Ministry Details
        case "getsectordetails":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->sector_id)){
                            $sector_id = $data->sector_id;
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorDetails($requestvalidationtoken,$httpMethod,$absolutePath,$sector_id,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;  
        // Part 4 : Get Officer Organisation / Ministry Sector Details
        case "getofficerorganisationsectormappingdetails":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                $jwtResult=false;
                $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->officerid)){
                            $officerid = $data->officerid;
                        }
                        else
                        {
                            $officerid =FALSE; 
                        }
                    }else{
                        $officerid =FALSE; 
                    }
                 $restHandler->GetOfficerOrganisationSectorMappingDetails($officerid,$functionName,json_encode($data),false);      
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
            }
                else{
                        $errorCode=200;
                        $errorMessage="JWT Token Verification Failed";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }

            }
        break;
          case "getofficerdetailsfromusername":
              
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                $jwtResult=false;
                $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->username)){
                            $username = $data->username;
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetUserDetailsFromUserName($requestvalidationtoken,$httpMethod,$absolutePath,$username,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;

        case "getorganisationdetailsbyid":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->id)){
                            $organisation_id = $data->id;
                            $mmdms_code = (isset($data->mmdmscode)&& $data->mmdmscode==1)? $data->mmdmscode : 0;
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetOrganisationMinistryDetailsById($requestvalidationtoken,$httpMethod,$absolutePath,$organisation_id,$mmdms_code,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;

        case "getorganisationlist":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->orgtype)){
                            $orgtype = $data->orgtype;
                            if(isset($data->isunique) && $data->isunique==1)
                            {
                                $isunique = true;
                            }
                            else
                            {
                                $isunique = false;
                            }
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetOrganisationList($requestvalidationtoken,$httpMethod,$absolutePath,$orgtype,$isunique,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;
        case "getorganisationofficerlist":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                        $orgtype =FALSE; 
                        $desigorder = FALSE;
                        $orgmmdmscode = FALSE;

                      if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->orgtype)&&!empty($data->orgtype)){
                            $orgtype = $data->orgtype;
                        }
                        if(isset($data->desigorder)&&!empty($data->desigorder)){
                            $desigorder = $data->desigorder;
                        }
                        if(isset($data->orgmmdmscode)&& !empty($data->orgmmdmscode)){
                            $orgmmdmscode = $data->orgmmdmscode;
                        }
                        
                    }else{
                        $orgtype =FALSE; 
                        $desigorder = FALSE;
                        $orgmmdmscode = FALSE;
                        
                    }
                    $restHandler->GetOrganisationOfficerList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,json_encode($data),$orgtype,$desigorder,$orgmmdmscode,false);     
                }
                else{
                        $errorCode=200;
                        $arrayError=array("error"=>"No Input Data");
                        $restHandler->throwError($errorCode,$arrayError,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;
        case "getsectorlist":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;

        case "getsectorofficermappinglist":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorOfficerMappingList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;


        case "getsectororgmappinglist":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorOrgMappingList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
            die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;

        case "getsectordetails":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->sector_id)){
                            $sector_id = $data->sector_id;
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorDetails($requestvalidationtoken,$httpMethod,$absolutePath,$sector_id,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;

        case "getsectorofficermapping":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->officer_id)){
                            $officer_id = $data->officer_id;
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorOfficerMapping($requestvalidationtoken,$httpMethod,$absolutePath,$officer_id,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;

        case "getsectororgmapping":
            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->sector_id)){
                            $sector_id = $data->sector_id;
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetSectorOrgMapping($requestvalidationtoken,$httpMethod,$absolutePath,$sector_id,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;
        
         case "getuserlist":

            $jwt = $headers['Authorization'];
            if (isset($jwt) && !empty($jwt)) {
            $jwtTokenpart = explode(" ", $jwt); //Bearer and 1 is space and 2 is jwt token.
            $bearer = $jwtTokenpart[0]; 
            if(strcmp(trim($bearer), 'Bearer')==0){
                $jwtToken = $jwtTokenpart[1];
                 $jwtResult=false;
                  $jwtResult=$restHandler->ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken);
                  if($jwtResult===true)
                {
                    if($data!=NULL && $data!=FALSE)
                    {
                        if(isset($data->onlyActive)){
                            $isActive = $data->onlyActive;
                            if($isActive===0)
                            {
                                $isActive=false;
                            }
                            else
                            {
                                $isActive=true;
                            }
                        }
                        else {
                                    $errorCode=200;
                                    $errorMessage="Invalid User Input";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        }
                    }else{
                                    $errorCode=200;
                                    $errorMessage="No Input Data";
                                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                                    die;                         
                        
                    }
                    $restHandler->GetUserList($requestvalidationtoken,$httpMethod,$absolutePath,$isActive,$functionName,json_encode($data),false);     
                }
                else{
                        $errorCode=200;
                        $errorMessage="Invaid JWT Token format";
                        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                        die;
                    }
                }
                else{
                    $errorCode=200;
                    $errorMessage="Invaid JWT Token format";
                    $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                    die;
                }
            }
            else{
                $errorCode=200;
                $errorMessage="Empty JWT Token";
                $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
                die;
            }
        break;
        
        
        case "" :
            $errorCode=200;
            $errorMessage="Empty JWT Token";
            $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
            die;
        break;
    }
}
 else {
        $restHandler = new RestHandler($c);
        $errorCode=422;
        $errorMessage= "Empty RVT Token Or Input Parameter Cannot be Null";
        $restHandler->throwError($errorCode,$errorMessage,$functionName,$data,false,false);
        die;
     
}


?>