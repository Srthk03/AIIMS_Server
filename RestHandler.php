<?php

namespace RestServices;

require_once("ConnectionService.php");
require_once("SimpleRest.php");
require_once("CasServiceData.php");
use DomainException;
use InvalidArgumentException;
use UnexpectedValueException;
class RestHandler extends SimpleRest {

    private $c;
    function __construct ($mysqli)
    {
       $this->c =$mysqli;
    }

//// PART 1.   GENERATE AUTHENTICATION DETAILS USING RVT///
public function GenerateAuthenticationDetails($requestvalidationtoken, $phone_number,$client_otp,$httpMethod,$absolutePath,$functionName,$data,$exception) 
    {
    try
       {
       
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        
         if (!is_null($rvtparam['clientAppId']) || $rvtparam['clientAppId'] != '') {
                $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
                $rvt = $this->ValidateRequestValidationToken($requestvalidationtoken,$httpMethod,$absolutePath,$casservicedata);
               
            if ($rvt == true){
                if(!empty($phone_number) && !empty($client_otp)){
                    $userdetails = $casservicedata->GetUserLoginDetails($phone_number,$client_otp,$rvtparam['nonce'],$rvtparam['timestamp']);
                } else{
                   
                    $statusCode = 200;
                    $errorMessage= 'User Credentials Not  Found'; 
                    $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
                }
                if(isset($userdetails) && $userdetails!=false){
                $jwtToken = $casservicedata->GenerateJWTtoken($userdetails);
                
                if($jwtToken==false || $jwtToken == '' || $jwtToken == NULL){
                  $statusCode = 200;
                  $errorMessage = 'No Data'; 
                  $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata);  
                }else{
                    $statusCode=200;
                    $requestContentType = $_SERVER['HTTP_ACCEPT'];
                    $successMessage= 'User Login Authorized Successfully';
                    $rawData=$jwtToken;
                   // $this->setHttpHeaders($requestContentType, $statusCode,$jwtToken);
                    $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
                }
            }else{
              $statusCode = 200;
              $errorMessage = 'Invalid Authentication Details';
              $this->throwError($statusCode, $errorMessage ,$functionName,$data,$exception,$casservicedata);  
            }
            }
            else 
            {
              $statusCode = 200;
              $errorMessage = 'Invalid RVT';
              $this->throwError($statusCode,$errorMessage ,$functionName,$data,$exception,$casservicedata);  
            }
        }
        else 
            {
              $statusCode = 200;
              $errorMessage = 'Invalid ClientAppId';
              $this->throwError($statusCode, $errorMessage ,$functionName,$data,$exception,$casservicedata);  
            }
    }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode, $errorMessage ,$functionName,$data,$ex,$casservicedata);  

    }
}


public function GenOtp($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$exception){
    // try{
        $rvtparam = $this->GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c, $rvtparam['clientAppId']);
        $rvt = $this->ValidateRequestValidationToken($requestvalidationtoken,$httpMethod,$absolutePath,$casservicedata);
        if($rvt == true){
            if(!empty($phone_number) && !empty($client_otp)){
                $otp = $casservicedata->GenerateOtp($phone_number);

                $statusCode = 200;
                $successMessage = "OTP Generated";

                $this->SendSuccessMessage($statusCode,$successMessage ,$functionName,$exception ,$casservicedata);

            // }

        }

    }
}

    public function VerOtp($requestvalidationtoken, $httpMethod, $absolutePath, $functionName, $data, $exception)
    {
        $rvtparam = $this->GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c, $rvtparam['clientAppId']);
        $rvt = $this->ValidateRequestValidationToken($requestvalidationtoken, $httpMethod, $absolutePath, $casservicedata);
        if ($rvt == true) {
            if (!empty($phone_number) && !empty($client_otp)) {
                $otp_validation = $casservicedata->VerifyOtp($phone_number, $client_otp, $otp, $salt);
                this->SendSuccessMessage($statusCode,$successMessage ,$functionName,$otp_validation, $exception ,$casservicedata);

            }


        }
    

//// PART 2.   GET USER DETAILS WITH JWT TOKEN AND SECRET KEY ///
public function GetUserDetails($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken,$functionName,$data,$exception)
    {
        try
    {
            $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
            $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
            $userEncryptedDetails = $casservicedata->GetUserDetailsFromJWTToken($jwtToken);
            if(isset($userEncryptedDetails) && !empty($userEncryptedDetails) && $userEncryptedDetails !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $statusCode=200;
                $successMessage='User Encrypted Data Sent Successfully';
                $rawData=$userEncryptedDetails;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);

            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}
//// END PART 2 /////

//// PART 4.   GET User Details with UserName WITH JWT TOKEN AND SECRET KEY ///
public function GetUserDetailsFromUserName($requestvalidationtoken,$httpMethod,$absolutePath,$userName,$functionName,$data,$exception)
    {
    try
    {
            $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
            $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
            $userDetails = $casservicedata->GetUserDetailsFromUserName($userName);
            if(isset($userDetails) && !empty($userDetails) && $userDetails !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $statusCode=200;
                $successMessage= 'User Data Sent Successfully';
                $rawData=$userDetails;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);

            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}
    //// END PART 5 /////

public function GetOrganisationMinistryDetailsById($requestvalidationtoken,$httpMethod,$absolutePath,$organisation_id,$mmdms_code,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $orgDetails = $casservicedata->GetOrganisationMinistryDetailsById($organisation_id,$mmdms_code);
        if(isset($orgDetails) && !empty($orgDetails) && $orgDetails !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $statusCode=200;
                $successMessage='Organisation Details Sent Successfully';
                $rawData =$orgDetails;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetOrganisationList($requestvalidationtoken,$httpMethod,$absolutePath,$orgtype,$isunique,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $organisationList = $casservicedata->GetOrganisationList($orgtype,$isunique);
        if(isset($organisationList) && !empty($organisationList) && $organisationList !=false){
                $statusCode=200;
                $successMessage='Organisation List Sent Successfully';
                $rawData = $organisationList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'No Data';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }    
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetUserList($requestvalidationtoken,$httpMethod,$absolutePath,$isActive,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $userList = $casservicedata->GetUserList($isActive);
        if(isset($userList) && !empty($userList) && $userList !=false){
                $statusCode=200;
                $successMessage='User List Sent Successfully';
                $rawData = $userList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Data Not Avaliable';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }    
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetSectorList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $sectorList = $casservicedata->GetSectorList();
        if(isset($sectorList) && !empty($sectorList) && $sectorList !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $statusCode=200;
                $successMessage='Sector List Sent Successfully';
                $rawData = $sectorList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}
/* To Get Officer Organisation Details */
public function GetOrganisationOfficerList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$orgtype=false,$desigorder=false,$orgmmdmscode=false,$exception)
    {
    try
    {
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $offorgList = $casservicedata->GetOrganisatinOfficerList($orgtype,$desigorder,$orgmmdmscode);  
        if(isset($offorgList) && !empty($offorgList) && $offorgList !=false){
                $statusCode=200;
                $successMessage='Sector List Sent Successfully';
                $rawData = $offorgList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid Data';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetSectorOfficerMappingList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $sectorList = $casservicedata->GetSectorOfficerMappingList();
        if(isset($sectorList) && !empty($sectorList) && $sectorList !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $successMessage='Sector Officer Mapping List Sent Successfully';
                $rawData = $sectorList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);         }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}


public function GetSectorOrgMappingList($requestvalidationtoken,$httpMethod,$absolutePath,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $sectorList = $casservicedata->GetSectorOrgMappingList();
            if(isset($sectorList) && !empty($sectorList) && $sectorList !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $successMessage='Sector Organisation Mapping List Sent Successfully';
                $rawData = $sectorList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetSectorDetails($requestvalidationtoken,$httpMethod,$absolutePath,$sector_id,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $sectorList = $casservicedata->GetSectorDetails($sector_id);
        if(isset($sectorList) && !empty($sectorList) && $sectorList !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails
                $successMessage='Sector Details Sent Successfully';
                $rawData = $sectorList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetSectorOfficerMapping($requestvalidationtoken,$httpMethod,$absolutePath,$officer_id,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $sectorList = $casservicedata->GetSectorOfficerMapping($officer_id);
        if(isset($sectorList) && !empty($sectorList) && $sectorList !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $successMessage='Sector Officer Mapping Sent Successfully';
                $rawData = $sectorList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);;
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function GetSectorOrgMapping($requestvalidationtoken,$httpMethod,$absolutePath,$sector_id,$functionName,$data,$exception)
    {
    try
    {
                  
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
        $sectorList = $casservicedata->GetSectorOrgMapping($sector_id);
        if(isset($sectorList) && !empty($sectorList) && $sectorList !=false){
                //$jsonarray["userdata"] = $userEncryptedDetails;
                $successMessage='Sector Org Mapping Sent Successfully';
                $rawData = $sectorList;
                $this->SendSuccessMessage($statusCode,$successMessage, $rawData ,$functionName,$data,$exception ,$casservicedata);
            }
            else{
                $statusCode = 200;
                $errorMessage = 'Invalid JWT Request';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$exception,$casservicedata); 
            }
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
    }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
    }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
    }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
    }
    catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
    }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

public function ValidateJWTToken($requestvalidationtoken,$httpMethod,$absolutePath,$jwtToken)
    {
    try
    {
        $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
        
         if (!empty($rvtparam['clientAppId'])) {
                $casservicedata = new CasServiceData($this->c,$rvtparam['clientAppId']);
                $rvt = $this->ValidateRequestValidationToken($requestvalidationtoken,$httpMethod,$absolutePath,$casservicedata,$jwtToken);
            if ($rvt === true){
                $jwtValidResult = $casservicedata->ValidateJWTToken($jwtToken);
            }else{
                $statusCode = 200;
                $errorMessage=  'Invalid RVT';
                $this->throwError($statusCode,$errorMessage,$functionName,$data,$ex,$casservicedata);       
            }
            if($jwtValidResult===true)
            {
                return true;
            }
        }
        else{
                $statusCode = 200;
                $rawData = array('error' => 'Invalid ClientAppId');
                 $this->throwError($statusCode,$rawData,$functionName,$data,$ex,$casservicedata);  
            }
        return false;
    }
    catch(InvalidArgumentException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
    catch(UnexpectedValueException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(SignatureInvalidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(BeforeValidException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
     catch(ExpiredException $ex)
    {
         $statusCode = 200;
         $errorMessage = $ex->getMessage();
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata);  
     }
    catch(Exception $ex)
    {
         $statusCode = 200;
         $errorMessage = 'Invalid Authentication Details';
         $this->throwError($statusCode,$errorMessage ,$functionName,$data,$ex,$casservicedata); 
     }
}

    
public function ValidateRequestValidationToken($requestvalidationtoken,$httpMethod,$absolutePath,$casservicedata,$jwtToken=false) {

    if (empty($requestvalidationtoken)) {
            return false;
        } else {
            $rvtparam = $this-> GetRequestValidationTokenDetails($requestvalidationtoken);
            $clientAppId = $rvtparam['clientAppId'];
            $signature = $rvtparam['signature'];
            $nonce = $rvtparam['nonce'];
            $timeStamp = $rvtparam['timestamp'];
            //Include Memory Cache Validation
            
            if (!empty($clientAppId) && !empty($nonce) && !empty($timeStamp)) {
                    
                    if (is_numeric($timeStamp)) {
                        if ($this->ValidateTimeStamp($timeStamp) == false) {
                         return false;
                        }
                    }
                    else
                    {
                        return false;
                    }

                    if (!empty($signature)) {
                        if ($casservicedata->VerifySignature($clientAppId,$signature,$httpMethod,$absolutePath,$nonce, $timeStamp,$jwtToken)) {
                            return true;
                        }
                        else {
                         
                         return false;
                        }
                    }
                    else
                    {
                        return false;
                    }
            }
            else {
                return false;
            }
         
        }
        return false;
    }

    public function SetMemoryCache($key,$value)
    {
        $memcache = new Memcache;
        $memcache->connect('localhost', 11211);
        $memcache->set($key, $value, false, 1800);
    }
    public function GetMemoryCache($key)
    {
        $memcache = new Memcache;
        $memcache->connect('localhost', 11211) or die ("Could not connect");
        return $memcache->get($key);
    }

    public function GetRequestValidationTokenDetails($requestvalidationtoken)
    {
    $rvtdata = array();   
    if (empty($requestvalidationtoken)) {
            return false;
        } else {
            $rvt = explode(":", $requestvalidationtoken);
            $rvtdata['clientAppId'] = $rvt[0];
            $rvtdata['signature'] = $rvt[1];
            $rvtdata['nonce'] = $rvt[2];
            $rvtdata['timestamp'] = $rvt[3];
            return $rvtdata;
       }
    }

    
    public function ValidateTimeStamp($timeStamp,$lowLimit=-30,$upperLimit=30) {
        $datetime1 = new \DateTime(date('Y-m-d H:i:s', $timeStamp));
        date_default_timezone_set("UTC");
        $datetime2 = new \DateTime(date('Y-m-d H:i:s'));
        if ($datetime1 === FALSE && $datetime2 === FALSE) {
            return false;
        }
        $oDiff = $datetime1->diff($datetime2);
        //die(); 
        if ($oDiff > $lowLimit && $oDiff <= $upperLimit) {
            return true;
        }
        return false;
    }


public function writeServiceLogs($functionName,$parameters, $response, $exception, $ip,$casservicedata=false) {
    if($casservicedata==false)
    {
        $casservicedata = new CasServiceData($this->c,false);
    }
        $casservicedata->writeServiceLogs($functionName,$parameters, $response, $exception, $ip);

    }

    public function encodeHtml($responseData) {
        $htmlResponse = "<table border='1'>";
        foreach ($responseData as $key => $value) {
            $htmlResponse .= "<tr><td>" . $key . "</td><td>" . $value . "</td></tr>";
        }
        $htmlResponse .= "</table>";
        return $htmlResponse;
    }

    public function encodeJson($responseData) {
        $jsonResponse = json_encode($responseData);
        return $jsonResponse;
    }

    public function encodeXml($responseData) {
        // creating object of SimpleXMLElement
        $xml = new SimpleXMLElement('<?xml version="1.0"?><mobile></mobile>');
        foreach ($responseData as $key => $value) {
            $xml->addChild($key, $value);
        }
        return $xml->asXML();
    }

    public function throwError($errorCode, $errorMessage,$functionName,$parameters,$exception,$casservicedata) {

        $requestContentType = $_SERVER['HTTP_ACCEPT'];

        $this->setHttpHeaders($requestContentType, $errorCode);
        $arrayError=array("statusCode"=>0,"message"=>$errorMessage);
        $response = $this->encodeJson($arrayError);
        $ip = $_SERVER['REMOTE_ADDR'];
        $this->writeServiceLogs($functionName,$parameters, $response, $exception, $ip,$casservicedata); 

        echo $response;
        die();
    }
    
    public function SendSuccessMessage($successCode,$successMessage, $rawData,$functionName,$parameters,$exception,$casservicedata,$jwtToken=false) {

        $requestContentType = $_SERVER['HTTP_ACCEPT'];
        $this->setHttpHeaders($requestContentType, $successCode);
        $arraySuccess=array('statuscode'=>1,'message'=>$successMessage,'data'=> $rawData);
        $response = $this->encodeJson($arraySuccess);
        $ip = $_SERVER['REMOTE_ADDR'];
        $this->writeServiceLogs($functionName,$parameters, $response, $exception, $ip ,$casservicedata);
        echo $response;
    }
    
    public function ValidateNonRepudiation($userNameDecoded, $timeIntervalinMinutes, $allowedMaxNumberOfAtttempts) {
        return false;
    }
}

?>