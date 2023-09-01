<?php
/* 
A domain Class to demonstrate RESTful web services
*/
namespace RestServices;

require_once("xss_excl.php");
require_once("RestHandler.php");
require_once("ConnectionService.php");
require_once "vendor/autoload.php";
use \Firebase\JWT\JWT;
//$jwt = new JWT();
Class CasServiceData{
    private $mysqli;
    private $applicationid;
    private $applicationname;
    private $apisharedkey;
    private $apisharediv;
    private $secretkey;
    private $clientappid;
    
    
    function __construct(\mysqli $mysqli,$clientappid) {
       $this->mysqli=$mysqli;
       $this->LoadClientAppIdDetails($clientappid);
    }

    
   
    
    public function LoadClientAppIdDetails($clientAppId)
    {
        $data = array();   
        $query = sprintf("SELECT application_id,application_name, application_login_page, ClientAppId,ApiSharedKey,ApiSharedIV, "
                . "SecretKey from application_login_master where active=1 and ClientAppId=%s",$this->GetSQLValueString($clientAppId,"text"));

        if ($stmt = $this->mysqli->prepare($query)) {
            mysqli_set_charset($this->mysqli,'utf8');
            $stmt->execute();
            $stmt->store_result();
            $stmt->bind_result($application_id,$application_name, $application_login_page, $ClientAppId,$ApiSharedKey,$ApiSharedIV, $SecretKey);
            while($stmt->fetch()){
                $this->applicationid      = $this->ReturnHTMLSecureString($application_id);
                $this->applicationname        = $this->ReturnHTMLSecureString($application_name);
                $this->clientappid     = $this->ReturnHTMLSecureString($ClientAppId);
                $this->apisharedkey   = $this->ReturnHTMLSecureString($ApiSharedKey);
                $this->apisharediv     = $this->ReturnHTMLSecureString($ApiSharedIV);
                $this->secretkey   = $this->ReturnHTMLSecureString($SecretKey);

            }
        }
        else {
        $this->clientappid=false;    
        }
     return false;  
    }

    
    public function UserDetails($phone_number,$client_otp,$nonce,$timestamp){

    }


    public function GenerateOtp($phone_number){
        $otp = rand(100000, 999999);
        
        $stmt = $this->mysqli->prepare('CALL store_otp(?, ?, @result)');
        $stmt->bind_param('ss', $phone_number, $otp);
        $stmt->execute();

        $result = $this->mysqli->query("SELECT @result");
        
        
        

        if($result == 1){
            //echo "executed";
            return json_encode(true);

        }
        else{
            //echo "not executed";
            return json_encode(false);

        }
        

        
        
    }

    public function VerifyOtp($phone_number, $client_otp, $otp, $salt){
        $stmt = $this->mysqli->prepare("CALL get_otp(?,?,@otp, @result)");
        $stmt->bind_param('ss',$phone_number, '' );
        $stmt->execute();

        $otp = $this->mysqli->query("SELECT @otp");
        $check = $this->mysqli->query("SELECT @result");
        

        if($check == 1){
            $otp_hash = hash('sha512', $otp);
            $verification_otp = hash('sha512', $otp_hash.$salt);
            if($verification_otp === $client_otp){
                return json_encode(true);
            }
            else{
                return json_encode(false);
            }
            

        }
        else{
            return false;
        }


        

    }

    

   

    //PART : 2
    public function GetUserLoginDetails($username,$password,$nonce,$timestamp,$bypasspassword=false)
    {
    $data = array(); 
    if(!preg_match('/^([a-z0-9_\.-]+)@([\da-z\.-]+)\.([a-z\.]{2,6})$/', $username)){
        $stmt = $this->mysqli->prepare("SELECT ur.user_id,ur.password,om.designation,om.cadre_id,om.servicecode_id,om.phone_no,om.batch,om.address,ur.user_name,om.email,om.mobile, 
        om.initial_name,om.officer_id,om.first_name,om.last_name,om.first_name_hi,om.last_name_hi,dm.desig_name
        FROM officer_master om 
        JOIN initial_name_title_master intm ON om.initial_name=intm.title_id
        JOIN user_login ur ON ur.officer_refid=om.officer_id 
        JOIN user_role_matrix urm ON urm.user_id=ur.user_id
        JOIN role_application_access_mapping racm ON racm.role_id=urm.role_id
        JOIN application_master am ON am.id=racm.application_id
        JOIN application_login_master alm ON  alm.application_id =am.id
        JOIN designation_master dm ON om.designation=dm.desig_id  
        WHERE ur.user_name =? and alm.ClientAppId=?
        and ur.require_password_change=0
        and am.active=1 and alm.active=1 and racm.active=1 and urm.active=1 and om.active=1
        and ur.active=1 and  dm.active=1 LIMIT 1");
    }
    //for email login
    else{
        $stmt = $this->mysqli->prepare("SELECT ur.user_id,ur.password,om.designation,om.cadre_id,om.servicecode_id,om.phone_no,om.batch,om.address,ur.user_name,om.email,om.mobile, 
om.initial_name,om.officer_id,om.first_name,om.last_name,om.first_name_hi,om.last_name_hi,dm.desig_name
        FROM officer_master om 
        JOIN initial_name_title_master intm ON om.initial_name=intm.title_id
        JOIN user_login ur ON ur.officer_refid=om.officer_id 
        JOIN user_role_matrix urm ON urm.user_id=ur.user_id
        JOIN role_application_access_mapping racm ON racm.role_id=urm.role_id
        JOIN application_master am ON am.id=racm.application_id
        JOIN application_login_master alm ON  alm.application_id =am.id
        JOIN designation_master dm ON om.designation=dm.desig_id  
        WHERE om.email = ?  and alm.ClientAppId=?
        and am.active=1 and alm.active=1 and racm.active=1 and urm.active=1 and om.active=1
        and ur.active=1 and  dm.active=1 LIMIT 1 ");
    }
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('ss', $this->GetSQLValueStringBind($username,"text"),$this->GetSQLValueStringBind($this->clientappid,"text")); // Bind "$username" to parameter.
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();
        $stmt->bind_result($user_id,$db_password,$designation,$cadre_id,$servicecode,$phoneno,$batch,$address, $username,$email,$mobile, $initial_name,$officer,$first_name,$last_name,$first_name_hi,$last_name_hi,$desig_name); // get variables from result.
        $stmt->fetch();
        $cpassword = strtolower(hash('sha512', $db_password . $nonce)); //database password
        $now = time();
        if ($stmt->num_rows == 1) { // If the user exists
            // We check if the account is locked from too many login attempts
            if ($bypasspassword===true || $cpassword === $password) {
            
            $data['user_id']       = $this->ReturnHTMLSecureString($user_id);
            $data['designation']    = $this->ReturnHTMLSecureString($designation);
            $data['cadre_id']    = $this->ReturnHTMLSecureString($cadre_id);
            $data['servicecode']    = $this->ReturnHTMLSecureString($servicecode);
            $data['phoneno']    = $this->ReturnHTMLSecureString($phoneno);
            $data['batch']    = $this->ReturnHTMLSecureString($batch);
            $data['address']    = $this->ReturnHTMLSecureString($address);
            $data['username']    = $this->ReturnHTMLSecureString($username);
            $data['email']        = $this->ReturnHTMLSecureString($email);
            $data['mobile']    = $this->ReturnHTMLSecureString($mobile);
            $data['initial_name']    = $this->ReturnHTMLSecureString($initial_name);
            $data['officer']    = $this->ReturnHTMLSecureString($officer);
            $data['first_name']     = $this->ReturnHTMLSecureString($first_name);
            $data['last_name']   = $this->ReturnHTMLSecureString($last_name);
            $data['first_name_hi']     = $this->ReturnHTMLSecureString($first_name_hi);
            $data['last_name_hi']   = $this->ReturnHTMLSecureString($last_name_hi);
            $data['desig_name']     = $this->ReturnHTMLSecureString($desig_name);
            //$data['last_name']   = $this->ReturnHTMLSecureString($last_name);
            }
             else {
            return false;    
            }
            return $data;
            }
        } 
        return false;
    }
    /// PART : 3
    public function GetOrganisationMinistryDetails($orgtype,$orgstatus,$orgmmdmscode,$sectorcode)
    {
        $data = array();   
        $query = sprintf("SELECT mo.mmdms_code,mo.name,mo.name_hi,mo.canonical_hindi,mo.type,mo.stdcode,mo.stdparentcode,ms.sector_id,ms.sector_name,omparent.id as parentid,
                         omparent.mmdms_code as parent_mmdmscode,omparent.name as parentname,omparent.name_hi as parenthindi,omparent.canonical_hindi as parentcanonical,
                         omparent.type as parenttype from mas_organisation mo 
                         LEFT JOIN mas_organisation omparent ON mo.parent_id=omparent.id 
                         LEFT JOIN sector_org_mapping som ON som.org_id=omparent.id
                         LEFT JOIN mas_sector ms ON ms.sector_id=som.sector_id
                         where 1=1 and (som.active=1 OR som.active IS NULL) ");
        if(!empty($orgtype) && is_numeric($orgtype)){
        $query .=" and mo.type= ".$this->GetSQLValueString($orgtype,"int");
        }
        if(!empty($orgstatus) && is_numeric($orgstatus)){
        $query .=" and mo.active= ".$this->GetSQLValueString($orgstatus,"int");
       
        }
        if(!empty($orgmmdmscode) && is_string($orgmmdmscode)){
        $query .=" and mo.mmdms_code=".$this->GetSQLValueString($orgmmdmscode,"text");
        }
        if(!empty($sectorcode) && is_string($sectorcode)){
        $query .=" and ms.sector_id=".$this->GetSQLValueString($sectorcode,"int");
        }
        
        //mysqli_set_charset($this->mysqli,'utf8');
        if ($stmt = $this->mysqli->prepare($query)) {
               
            $stmt->execute();
            $stmt->store_result();
            $stmt->bind_result($mmdms_code,$name, $name_hi, $canonicalname,$type,$stdcode, $stdparentcode,$sectorid,$sectorname,$parentid,$pmmdmscode,$parentname,$parentnamehindi,$parentcanonical,$parenttype);
            while($stmt->fetch()){
                    array_push($data,array(
                    "mmdms_code"=> utf8_encode($mmdms_code),
                    "name"=>utf8_encode($name),
                    //"name_hi" =>htmlentities(utf8_encode($name_hi)),
                    "canonical_name" => utf8_encode($canonicalname),
                    "type"=>utf8_encode($type),
                    "stdcode"=>utf8_encode($stdcode),
                    "stdparentcode"=>utf8_encode($stdparentcode),
                    "sectorid"=> utf8_encode($sectorid),
                    "sector"=> utf8_encode($sectorname),
                    "parentid"=>utf8_encode($parentid),
                    "parentmmdmscode"=>utf8_encode($pmmdmscode),
                    "parentname"=>utf8_encode($parentname),
                    //"parentnamehi"=>utf8_encode($parentnamehindi),
                    "parentcanonical"=>utf8_encode($parentcanonical), 
                    "parenttype"=>utf8_encode($parenttype)
                ) );
            }
        return $data;
        }
        else {
        return false ;   
        }
     return false;
    }
    //// PART : 4
    public function GetOfficerOrgSectorMappingDetails($officerid)
    {
        $data = array();   
        $query = sprintf("SELECT om.officer_id ,om.first_name,om.last_name,ms.sector_id,ms.sector_name,ms.sector_name_hi,ms.sector_shortname,
                        group_concat(som.org_id) as organisation,group_concat(mo.name) as orgname,group_concat(mo.name_hi) as orgnamehi,group_concat(mo.canonical_name) as orgcanonicalname,group_concat(mo.canonical_hindi) as orgcanonicalnamehi,group_concat(mo.mmdms_code) as orgmmdmscode
                        FROM officer_master om 
                        JOIN sector_officer_mapping soom ON soom.officer_id=om.officer_id
                        JOIN mas_sector ms On ms.sector_id = soom.sector_id
                        JOIN sector_org_mapping som ON som.sector_id=ms.sector_id
                        JOIN mas_organisation mo ON mo.id= som.org_id
                        where ms.active=1 and som.active=1 and soom.active=1 and om.active=1 ");
        if(!empty($officerid) && is_numeric($officerid)){
        $query .=" and om.officer_id= ".$this->GetSQLValueString($officerid,"int");
        }
        $query .=" group by ms.sector_id,om.officer_id";
        
        if ($stmt = $this->mysqli->prepare($query)) {
             mysqli_set_charset($this->mysqli,'utf8');  
            $stmt->execute();
            $stmt->store_result();
            $stmt->bind_result($officerid,$firstname, $lastname, $sectorid,$sectorname,$sector_name_hi,$sectorshortname,$orgid,$orgname,$orgnamehi,$orgcanonicalname,$orgcanonicalnamehi,$orgmmdmscode);
            while($stmt->fetch()){
                    array_push($data,array(
                    "officerid"=> utf8_encode($officerid),
                    "officername"=>utf8_encode($firstname).' '.utf8_encode($lastname),
                    "sectorid" => utf8_encode($sectorid),
                    "sectorname"=>utf8_encode($sectorname),
                    "sector_name_hi"=>$sector_name_hi,
                    "sector_short_name"=>utf8_encode($sectorshortname),
                    "orgid"=>utf8_encode($orgid),
                    "orgname"=> utf8_encode($orgname),
                    "orgnamehi"=> utf8_encode($orgnamehi),
                    "orgcanonicalname"=> utf8_encode($orgcanonicalname),
                    "orgcanonicalnamehi"=> utf8_encode($orgcanonicalnamehi),
                    "orgmmdmscode"=> utf8_encode($orgmmdmscode) 
                ));
            }
        return $data;
        }
        else {
        return false ;   
        }
     return false;  
    }

    public function GetOrganisationMinistryDetailsById($organisation_id,$mmdms_code)
    {
        $id =  $organisation_id;

        $data = array(); 
        $stmt = $this->mysqli->prepare("SELECT 
	  mo.mmdms_code, 
	  mo.name, 
	  mo.name_hi, 
	  mo.canonical_name, 
	  mo.canonical_hindi, 
	  mo.stdcode, 
	  mo.description, 
	  mo.type, 
	  mo.parent_id, 
	  ( SELECT pmcode.stdcode FROM mas_organisation pmcode WHERE pmcode.id = mo.parent_id ) AS parentstdcode, 
          ( SELECT pmcode1.mmdms_code FROM mas_organisation pmcode1 WHERE pmcode1.id = mo.parent_id ) AS parentmmdmscode,
	  ( SELECT pmo.name FROM mas_organisation pmo join type_master tmp on tmp.id = pmo.type where pmo.id = mo.parent_id ) as parent_type, 
	  ( SELECT tm.id FROM type_master tm join mas_organisation pmo on pmo.type = tm.id where pmo.id = mo.parent_id ) as ptype, 
	  mo.priority, 
	  mo.active,
	  ms.sector_name,
	  ms.sector_name_hi,
	  tm3.name org_type_name
	FROM 
	mas_organisation mo
                LEFT JOIN sector_org_mapping som ON som.org_id=mo.id
                LEFT JOIN mas_sector ms ON ms.sector_id=som.sector_id
                LEFT JOIN type_master tm3 ON tm3.id=mo.type
                where ".(($mmdms_code==0)? "mo.id": "mo.mmdms_code")." = ?");
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('s', $this->GetSQLValueStringBind($id,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(
            $mmdms_code,
            $name, 
            $name_hi, 
            $canonicalname,
            $canonicalhindi,
            $stdcode, 
            $description,
            $type,
            $parentid,
            $stdparentcode,
            $parentmmdmscode,
            $parent_type,
            $ptype,
            $priority,
            $active,
            $sector_name,
            $sector_name_hi,
            $org_type_name
        );
            $stmt->fetch();
            $data["mmdms_code"]     = $this->ReturnHTMLSecureString($mmdms_code);
            $data["name"]           = $this->ReturnHTMLSecureString(str_replace('&','and',$name));
            $data["name_hi"]        = $this->ReturnHTMLSecureString($name_hi);
            $data["canonical_name"] = $this->ReturnHTMLSecureString(str_replace('&','and',$canonicalname));
            $data["canonical_hindi"] = $this->ReturnHTMLSecureString($canonicalhindi);
            $data["type"]           = $this->ReturnHTMLSecureString($type);
            $data["stdcode"]        = $this->ReturnHTMLSecureString($stdcode);
            $data["stdparentcode"]  = $this->ReturnHTMLSecureString($stdparentcode);
            $data["parentmmdmscode"]  = $this->ReturnHTMLSecureString($parentmmdmscode);
            $data["parentid"]       = $this->ReturnHTMLSecureString($parentid);
            $data["description"]    = $this->ReturnHTMLSecureString($description);
            $data["parent_type"]    = $this->ReturnHTMLSecureString($parent_type);
            $data["ptype"]          = $this->ReturnHTMLSecureString($ptype);
            $data["priority"]       = $this->ReturnHTMLSecureString($priority);
            $data["active"]         = $this->ReturnHTMLSecureString($active);
            $data["sector_name"]    = $this->ReturnHTMLSecureString($sector_name);
            $data["sector_name_hi"] = $this->ReturnHTMLSecureString($sector_name_hi);
            $data["org_type_name"]  = $this->ReturnHTMLSecureString($org_type_name);
            $data["org_type_name"]  = $this->ReturnHTMLSecureString($org_type_name);
            return $data;
        } 
        return false;
    }

    public function GetOrganisationList($orgtype,$isunique=true)
    {
        if ($orgtype==0) {
            $where = ' ';
        }else{
            $where = ' where mo.type = ? ';
        }

        $data = array(); 
        $stmt = $this->mysqli->prepare("SELECT 
                                          DISTINCT (mo.id), 
                                          mo.mmdms_code,
                                          mo.name, 
                                          mo.name_hi, 
                                          mo.canonical_name,
                                          mo.canonical_hindi, 
                                          mo.description, 
                                          mo.type, 
                                          tm.name as typename, 
                                          ( CASE WHEN mo.parent_id=0 OR mo.parent_id IS NULL THEN 0
                                            ELSE
                                            (SELECT 
                                              distinct(tmp.id) 
                                            FROM 
                                              mas_organisation pmo 
                                              join type_master tmp on tmp.id = pmo.type 
                                            where 
                                              pmo.id = mo.parent_id)
                                              END
                                          ) as ptypeid, 
                                          (
                                            CASE WHEN mo.parent_id=0 OR mo.parent_id IS NULL THEN NULL
                                            ELSE
                                            (
                                            SELECT 
                                              distinct(tmp.name) 
                                            FROM 
                                              mas_organisation pmo 
                                              join type_master tmp on tmp.id = pmo.type 
                                            where 
                                              pmo.id = mo.parent_id)
                                              END
                                          ) as ptype, 
                                          mo.parent_id, 
                                          (
                                             CASE WHEN mo.parent_id=0 OR mo.parent_id IS NULL THEN NULL
                                            ELSE
                                            (
                                            SELECT 
                                              name 
                                            FROM 
                                              mas_organisation 
                                            where 
                                              id = mo.parent_id)
                                              END
                                          ) as pname, 
                                          (
                                          CASE WHEN mo.parent_id=0 OR mo.parent_id IS NULL THEN 0
                                          ELSE
                                            (SELECT 
                                              mmdms_code 
                                            FROM 
                                              mas_organisation 
                                            where 
                                              id = mo.parent_id)
                                              END
                                          ) as parentmmdms_code,
                                          mo.priority, 
                                          mo.active,
                                          ms.sector_name,
                                          ms.sector_name_hi
                                        FROM 
                                          mas_organisation mo 
                                          join type_master as tm on tm.id = mo.type 
                                          LEFT JOIN sector_org_mapping som ON som.org_id=mo.id
                                          LEFT JOIN mas_sector ms ON ms.sector_id=som.sector_id
                                       ".$where.(($isunique==true)?' GROUP BY mo.id ':'')." 
                                        order by 
                                          tm.type_pro ASC, 
                                          mo.parent_id, 
                                          mo.priority IS NULL, 
                                          mo.priority ASC,
                                          mo.name ASC");
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        if ($orgtype==0) {
        }else{
             $stmt->bind_param('s', $this->GetSQLValueStringBind($orgtype,"int")); 
        }
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(

            $id,
            $mmdms_code,    
            $name,
            $name_hi,
            $canonical_name,
            $canonical_hindi,
            $description,
            $type,
            $typename,
            $ptypeid,      
            $ptype,
            $parent_id,
            $pname,
            $parentmmdms_code,
            $priority,
            $active,
            $sector_name,
            $sector_name_hi

        );
            while($stmt->fetch()){
                    array_push($data,array(
                    "id"=> $this->ReturnHTMLSecureString($id),
                    "mmdms_code"=> $this->ReturnHTMLSecureString($mmdms_code),
                    "name"=>$this->ReturnHTMLSecureString($name),
                    "name_hi" =>$this->ReturnHTMLSecureString($name_hi),
                    "canonical_name" => $this->ReturnHTMLSecureString($canonical_name),
                    "canonical_hindi" => $this->ReturnHTMLSecureString($canonical_hindi),
                    "description"=>$this->ReturnHTMLSecureString($description),
                    "type"=>$this->ReturnHTMLSecureString($type),
                    "typename"=>$this->ReturnHTMLSecureString($typename),
                    "ptypeid"=>$this->ReturnHTMLSecureString($ptypeid),
                    "ptype"=>$this->ReturnHTMLSecureString($ptype),
                    "parent_id"=>$this->ReturnHTMLSecureString($parent_id),
                    "pname"=>$this->ReturnHTMLSecureString($pname),
                    "parentmmdms_code"=>$this->ReturnHTMLSecureString($parentmmdms_code),
                    "priority"=>$this->ReturnHTMLSecureString($priority),
                    "active"=>$this->ReturnHTMLSecureString($active),
                    "sector_name"=>$this->ReturnHTMLSecureString($sector_name),
                    "sector_name_hi"=>$this->ReturnHTMLSecureString($sector_name_hi)
                ) );
            }
        return $data;
        } 
        return false;
    }

    public function GetUserList($isActive)
    {
        if ($isActive===false) {
            $where = ' ';
        }else{
            $where = ' AND ul.active = 1 ';
        }

        $data = array(); 
        $stmt = $this->mysqli->prepare("SELECT ul.user_id,ul.user_name,ul.active 
            FROM user_login ul join officer_master om on om.officer_id=ul.officer_refid
            join user_role_matrix urm on urm.user_id=ul.user_id and urm.active=1
            join role_master rm on rm.role_id=urm.role_id and rm.active=1
            join role_application_access_mapping racm on racm.role_id=rm.role_id and racm.active=1
            join application_master am on am.id = racm.application_id and am.active=1
            join application_login_master alm on alm.application_master_id=am.id and alm.active=1
            WHERE 1=1 AND alm.ClientAppId='$this->clientappid' ".$where." 
                                        order by ul.user_id ASC");
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(
            $userid,
            $username,
            $active
        );
            while($stmt->fetch()){
                    array_push($data,array(
                    "userid"=> $this->ReturnHTMLSecureString($userid),
                    "username"=>$this->ReturnHTMLSecureString($username),
                    "active" =>$this->ReturnHTMLSecureString($active)
                ) );
            }
        return $data;
        } 
        return false;
    }
    /* OFFICER ORGANISATION LIST */
    public function GetOrganisatinOfficerList($orgtype,$desigorder,$orgmmdmscode)
    {
        $data = array(); 
        $query ="SELECT om.officer_id,CONCAT(itm.title_name,' ',om.first_name,' ',om.last_name) AS  officer_name,
            dm.desig_name,
            mp.post_name,mo.name as orgname,mo.id as orgid,mo.mmdms_code,om.phone_no,om.mobile
            FROM officer_master om 
            JOIN designation_master dm ON om.designation=dm.desig_id
            JOIN initial_name_title_master itm on itm.title_id = om.initial_name
            JOIN user_post_allocation upa on upa.user_id=om.officer_id 
            JOIN mas_post mp on mp.post_id=upa.post_id
            JOIN mas_organisation mo on mo.id=mp.org_id
            WHERE om.active=1 and upa.active=1 and mp.active=1 ";
        
        if(!empty($orgtype) ){
            if(is_array($orgtype)){
                $query .=" and mo.type IN (".implode(",",$orgtype).") ";
              }
              else if(is_numeric($orgtype)){
                $query .=" and mo.type =".$this->GetSQLValueStringBind($orgtype,"int");
            }
        }
        if(!empty($desigorder) ){
            if(is_array($desigorder)){
                    $query .=" and dm.priority IN (".implode(",",$desigorder).") ";
            }
            else if(is_numeric($desigorder)){
                $query .=" and dm.priority =".$this->GetSQLValueStringBind($desigorder,"int");
            }
        }
        if(!empty($orgmmdmscode) ){
            if(is_array($orgmmdmscode)){
                    $query .=" and mo.mmdms_code  IN (".implode(",",$orgmmdmscode).") ";
            }
            else if(is_numeric($orgmmdmscode)){
              $query .=" and mo.mmdms_code  =".$this->GetSQLValueStringBind($orgmmdmscode,"int");
            }
        }
        $stmt = $this->mysqli->prepare($query);
  
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        //$stmt->bind_param('s', $this->GetSQLValueStringBind($type,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(

            $officer_id, $officer_name,$designation, $officer_post, $orgname,$orgid,$mmdms_code, $phone ,$mobile

        );
            while($stmt->fetch()){
                    array_push(
                        $data,array(
                            "officerid"=> $this->ReturnHTMLSecureString($officer_id),
                            "officername"=>$this->ReturnHTMLSecureString($officer_name),
                            "designation"=>$this->ReturnHTMLSecureString($designation),
                            "officerpost" =>$this->ReturnHTMLSecureString($officer_post),
                            "orgid" => $this->ReturnHTMLSecureString($orgid),
                            "mmdms_code" => $this->ReturnHTMLSecureString($mmdms_code),
                            "orgname" => $this->ReturnHTMLSecureString($orgname),
                            "phone"=>$this->ReturnHTMLSecureString($phone),
                            "mobile"=>$this->ReturnHTMLSecureString($mobile)
                        ) 
                    );
            }
        return $data;
        } 
        return false;
    }
    
    /* SECTOR LIST */ 
    public function GetSectorList()
    {
        $data = array(); 
        $stmt = $this->mysqli->prepare("SELECT sector_id, sector_name, sector_name_hi, sector_shortname, sector_description, active,date_created from mas_sector where active=1");
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        //$stmt->bind_param('s', $this->GetSQLValueStringBind($type,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(

            $sector_id, $sector_name, $sector_name_hi, $sector_shortname, $sector_description, $active, $date_created

        );
            while($stmt->fetch()){
                    array_push(
                        $data,array(
                            "sector_id"=> $this->ReturnHTMLSecureString($sector_id),
                            "sector_name"=>$this->ReturnHTMLSecureString($sector_name),
                            "sector_name_hi" =>$this->ReturnHTMLSecureString($sector_name_hi),
                            "sector_shortname" => $this->ReturnHTMLSecureString($sector_shortname),
                            "sector_description"=>$this->ReturnHTMLSecureString($sector_description),
                            "active"=>$this->ReturnHTMLSecureString($active),
                            "date_created"=>$this->ReturnHTMLSecureString($date_created)

                        ) 
                    );
            }
        return $data;
        } 
        return false;
    }


    public function GetSectorOrgMappingList()
    {
        $data = array(); 
        $stmt = $this->mysqli->prepare("SELECT ms.sector_id,ms.sector_name,group_concat(DISTINCT mo.name order by /*tmo.type_pro,mo.parent_id,*/mo.priority SEPARATOR ', ') as org_name from sector_org_mapping as som
    join mas_organisation as mo on mo.id = som.org_id
    join mas_sector as ms on ms.sector_id = som.sector_id
    join type_master as tmo on tmo.id = mo.type
    where som.active=1 group by som.sector_id");
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        //$stmt->bind_param('s', $this->GetSQLValueStringBind($type,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(
            $sector_id, $sector_name, $org_name
        );
            while($stmt->fetch()){
                    array_push(
                        $data,array(
                            "sector_id"=> $this->ReturnHTMLSecureString($sector_id),
                            "sector_name"=>$this->ReturnHTMLSecureString($sector_name),
                            "org_name" =>$this->ReturnHTMLSecureString($org_name)
                        ) 
                    );
            }
        return $data;
        } 
        return false;
    }

    public function GetSectorOfficerMappingList()
    {
        $data = array(); 
        $stmt = $this->mysqli->prepare("SELECT moo.officer_id,concat(moo.first_name,' ',moo.last_name)as officer_name,group_concat(DISTINCT mos.sector_name SEPARATOR ', ') as sector_name 
                from sector_officer_mapping as som
                Left join mas_sector as mos on mos.sector_id = som.sector_id
                Left join officer_master as moo on moo.officer_id = som.officer_id
                where som.active=1 group by som.officer_id");
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        //$stmt->bind_param('s', $this->GetSQLValueStringBind($type,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(

            $officer_id, $officer_name, $sector_name

        );
            while($stmt->fetch()){
                    array_push(
                        $data,array(
                            "officer_id"=> $this->ReturnHTMLSecureString($officer_id),
                            "officer_name"=>$this->ReturnHTMLSecureString($officer_name),
                            "sector_name" =>$this->ReturnHTMLSecureString($sector_name)
                        ) 
                    );
            }
        return $data;
        } 
        return false;
    }

    public function GetSectorDetails($sector_id)
    {
        $id =  $sector_id;
        $data = array();

        $stmt = $this->mysqli->prepare("SELECT ms.sector_name, ms.sector_name_hi, ms.sector_shortname, ms.sector_description, ms.active, GROUP_CONCAT( mo.name separator ', ') org_names, GROUP_CONCAT(mo.name_hi separator ', ') org_names_hi from mas_sector AS ms 
            LEFT JOIN sector_org_mapping som  ON ms.sector_id=som.sector_id 
            LEFT JOIN mas_organisation mo ON som.org_id=mo.id
            where ms.sector_id = ?");

    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('s', $this->GetSQLValueStringBind($id,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(
            $sector_name,$sector_name_hi,$sector_shortname,$sector_description,$active, $org_names, $org_names_hi
        );
            $stmt->fetch();
            $data["sector_name"]        = $this->ReturnHTMLSecureString($sector_name);
            $data["sector_name_hi"]     = $this->ReturnHTMLSecureString($sector_name_hi);
            $data["sector_shortname"]   = $this->ReturnHTMLSecureString($sector_shortname);
            $data["sector_description"] = $this->ReturnHTMLSecureString($sector_description);
            $data["active"]             = $this->ReturnHTMLSecureString($active);
            $data["org_names"]          = $this->ReturnHTMLSecureString($org_names);
            $data["org_names_hi"]       = $this->ReturnHTMLSecureString($org_names_hi);
            return $data;
        } 
        return false;
    }

    public function GetSectorOfficerMapping($officer_id)
    {
        $data = array();

        $stmt = $this->mysqli->prepare("SELECT moo.officer_id,
                concat(moo.first_name,' ',moo.last_name) as officer_name,
                group_concat(som.sector_id) as sector_ids,
                som.active,
                GROUP_CONCAT( mos.sector_name separator ',') as sector_names,
                GROUP_CONCAT( mos.sector_name_hi separator ',') as sector_names_hi,
                GROUP_CONCAT( mo.id separator ',') org_ids,
                GROUP_CONCAT( mo.name separator ',') org_names, 
                GROUP_CONCAT(mo.name_hi separator ',') org_names_hi 
                from sector_officer_mapping as som
                Left join mas_sector as mos on mos.sector_id = som.sector_id
                Left join officer_master as moo on moo.officer_id = som.officer_id
                LEFT JOIN sector_org_mapping som2  ON mos.sector_id = som2.sector_id 
                LEFT JOIN mas_organisation mo ON som2.org_id=mo.id
                where som.officer_id=? and som.active=1
                group by som.officer_id");

    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('s', $this->GetSQLValueStringBind($officer_id,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(
            $officer_id,$officer_name,$sector_ids,$active,$sector_names,$sector_names_hi,$org_ids,$org_names,$org_names_hi
        );
            $stmt->fetch();

            $data["officer_id"]        = $this->ReturnHTMLSecureString($officer_id);
            $data["officer_name"]      = $this->ReturnHTMLSecureString($officer_name);
            $data["sector_ids"]       = $this->ReturnHTMLSecureString($sector_ids);
            $data["sector_names"]       = $this->ReturnHTMLSecureString($sector_names);
            $data["sector_names_hi"]       = $this->ReturnHTMLSecureString($sector_names_hi);
            $data["org_ids"]            = $this->ReturnHTMLSecureString($org_ids);
            $data["org_names"]       = $this->ReturnHTMLSecureString($org_names);
            $data["org_names_hi"]       = $this->ReturnHTMLSecureString($org_names_hi);
            $data["active"]            = $this->ReturnHTMLSecureString($active);
            return $data;
        } 
        return false;
    }


    public function GetSectorOrgMapping($sector_id)
    {
        $data = array();

        $stmt = $this->mysqli->prepare("SELECT ms.sector_id,ms.sector_name,group_concat(mo.priority order by mo.priority separator ' *-* ') as org_name_priority,group_concat(mo.name order by mo.priority separator ' *-* ') as org_name_label,group_concat(mo.name_hi order by mo.priority separator ' *-* ') as org_name_hi_label,group_concat(mo.id order by mo.priority separator ' *-* ') as org_name_value,group_concat(som.org_id,' ') as org_name,group_concat(IFNULL(mo.stdcode, 0) order by mo.priority separator ' *-* ') as org_stdcode,som.active from sector_org_mapping as som
        Left join mas_organisation as mo on mo.id = som.org_id
        Left join mas_sector as ms on ms.sector_id = som.sector_id
        where som.active=1 AND ms.sector_id=? and mo.active=1 group by som.sector_id order by mo.type");

    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('s', $this->GetSQLValueStringBind($sector_id,"int")); 
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();

        $stmt->bind_result(
            $sector_id,$sector_name,$org_name_priority,$org_name_label,$org_name_hi_label,$org_name_value,$org_name,$org_stdcode,$active
        );
            $stmt->fetch();

            $data["sector_id"]          = $this->ReturnHTMLSecureString($sector_id);
            $data["sector_name"]        = $this->ReturnHTMLSecureString($sector_name);
            $data["org_name_priority"]  = $this->ReturnHTMLSecureString($org_name_priority);
            $data["org_name_label"]     = $this->ReturnHTMLSecureString($org_name_label);
            $data["org_name_hi_label"]  = $this->ReturnHTMLSecureString($org_name_hi_label);
            $data["org_name_value"]     = $this->ReturnHTMLSecureString($org_name_value);
            $data["org_name"]           = $this->ReturnHTMLSecureString($org_name);
            $data["org_stdcode"]        = $this->ReturnHTMLSecureString($org_stdcode);
            $data["active"]             = $this->ReturnHTMLSecureString($active);
            return $data;
        } 
        return false;
    }
    
    public function ValidateUserDetails($userid,$username)
    {
    $data = array(); 
    if(!preg_match('/^([a-z0-9_\.-]+)@([\da-z\.-]+)\.([a-z\.]{2,6})$/', $username)){
        $stmt = $this->mysqli->prepare("SELECT ur.user_id
        FROM officer_master om 
        JOIN user_login ur ON ur.officer_refid=om.officer_id 
        JOIN user_role_matrix urm ON urm.user_id=ur.user_id
        JOIN role_application_access_mapping racm ON racm.role_id=urm.role_id
        JOIN application_master am ON am.id=racm.application_id
        JOIN application_login_master alm ON  alm.application_id =am.id
        JOIN designation_master dm ON om.designation=dm.desig_id  
        WHERE ur.user_id=? and ur.user_name =? and alm.ClientAppId=? 
        and am.active=1 and alm.active=1 and racm.active=1 and urm.active=1 and om.active=1
        and ur.active=1 and  dm.active=1 LIMIT 1");
    }
    //for email login
    else{
        $stmt = $this->mysqli->prepare("SELECT ur.user_id
        FROM officer_master om 
        JOIN user_login ur ON ur.officer_refid=om.officer_id 
        JOIN user_role_matrix urm ON urm.user_id=ur.user_id
        JOIN role_application_access_mapping racm ON racm.role_id=urm.role_id
        JOIN application_master am ON am.id=racm.application_id
        JOIN application_login_master alm ON  alm.application_id =am.id
        JOIN designation_master dm ON om.designation=dm.desig_id  
        WHERE ur.user_id=? and om.email = ?  and alm.ClientAppId=?
        and am.active=1 and alm.active=1 and racm.active=1 and urm.active=1 and om.active=1
        and ur.active=1 and  dm.active=1 LIMIT 1 ");
    }
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('iss', $this->GetSQLValueStringBind($userid,"int") ,$this->GetSQLValueStringBind($username,"text"),$this->GetSQLValueStringBind($this->clientappid,"text")); // Bind "$username" to parameter.
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();
        $stmt->bind_result($user_id); // get variables from result.
        $stmt->fetch();
        $now = time();
        
        if ($stmt->num_rows == 1) { // If the user exists
            // We check if the account is locked from too many login attempts
            if ($user_id == $userid) {
            return true;
                
            }
             else {
            return false;    
            }
           
            }
        } 
        return false;
    }
      
     public function GetUserDetailsFromUserName($username)
    {
    $data = array(); 
    if(!preg_match('/^([a-z0-9_\.-]+)@([\da-z\.-]+)\.([a-z\.]{2,6})$/', $username)){
        $stmt = $this->mysqli->prepare("SELECT ur.user_id,om.designation,om.cadre_id,om.servicecode_id,om.phone_no,om.fax_no,om.batch,om.address,ur.user_name,om.email,om.mobile, 
om.initial_name,intm.title_name_hi,om.officer_id,om.first_name,om.last_name,om.first_name_hi,om.last_name_hi,dm.desig_name
        FROM officer_master om 
        JOIN initial_name_title_master intm ON om.initial_name= intm.title_id
        JOIN user_login ur ON ur.officer_refid=om.officer_id 
        JOIN user_role_matrix urm ON urm.user_id=ur.user_id
        JOIN role_application_access_mapping racm ON racm.role_id=urm.role_id
        JOIN application_master am ON am.id=racm.application_id
        JOIN application_login_master alm ON  alm.application_id =am.id
        JOIN designation_master dm ON om.designation=dm.desig_id  
        WHERE ur.user_name =? and alm.ClientAppId=?
        and am.active=1 and alm.active=1 and racm.active=1 and urm.active=1 and om.active=1
        and ur.active=1 and  dm.active=1 LIMIT 1");
    }
    //for email login
    else{
        $stmt = $this->mysqli->prepare("SELECT ur.user_id,om.designation,om.cadre_id,om.servicecode_id,om.phone_no,om.fax_no,om.batch,om.address,ur.user_name,om.email,om.mobile, 
om.initial_name,intm.title_name_hi,om.officer_id,om.first_name,om.last_name,om.first_name_hi,om.last_name_hi,dm.desig_name
        FROM officer_master om 
        JOIN initial_name_title_master intm ON om.initial_name= intm.title_id
        JOIN user_login ur ON ur.officer_refid=om.officer_id 
        JOIN user_role_matrix urm ON urm.user_id=ur.user_id
        JOIN role_application_access_mapping racm ON racm.role_id=urm.role_id
        JOIN application_master am ON am.id=racm.application_id
        JOIN application_login_master alm ON  alm.application_id =am.id
        JOIN designation_master dm ON om.designation=dm.desig_id  
        WHERE om.email = ?  and alm.ClientAppId=?
        and am.active=1 and alm.active=1 and racm.active=1 and urm.active=1 and om.active=1
        and ur.active=1 and  dm.active=1 LIMIT 1 ");
    }
    mysqli_set_charset($this->mysqli ,'utf8');
    if ($stmt) {
        $stmt->bind_param('ss', $this->GetSQLValueStringBind($username,"text"),$this->GetSQLValueStringBind($this->clientappid,"text")); // Bind "$username" to parameter.
        $stmt->execute(); // Execute the prepared query.
        $stmt->store_result();
        $stmt->bind_result($user_id,$designation,$cadre_id,$servicecode,$phoneno,$faxno,$batch,$address, $username,$email,$mobile, $initial_name,$initial_name_hi,$officer,$first_name,$last_name,$first_name_hi,$last_name_hi,$desig_name); // get variables from result.
        $stmt->fetch();
        $now = time();
        
        if ($stmt->num_rows == 1) { // If the user exists
            // We check if the account is locked from too many login attempts
            
            $data['user_id']       = $this->ReturnHTMLSecureString($user_id);
            $data['designation']    = $this->ReturnHTMLSecureString($designation);
            $data['cadre_id']    = $this->ReturnHTMLSecureString($cadre_id);
            $data['servicecode']    = $this->ReturnHTMLSecureString($servicecode);
            $data['phoneno']    = $this->ReturnHTMLSecureString($phoneno);
            $data['faxno']    = $this->ReturnHTMLSecureString($faxno);
            $data['batch']    = $this->ReturnHTMLSecureString($batch);
            $data['address']    = $this->ReturnHTMLSecureString($address);
            $data['username']    = $this->ReturnHTMLSecureString($username);
            $data['email']        = $this->ReturnHTMLSecureString($email);
            $data['mobile']    = $this->ReturnHTMLSecureString($mobile);
            $data['initial_name']    = $this->ReturnHTMLSecureString($initial_name);
            $data['initial_name_hi']    = $this->ReturnHTMLSecureString($initial_name_hi);
            $data['officer']    = $this->ReturnHTMLSecureString($officer);
            $data['first_name']     = $this->ReturnHTMLSecureString($first_name);
            $data['last_name']   = $this->ReturnHTMLSecureString($last_name);
            $data['first_name_hi']     = $this->ReturnHTMLSecureString($first_name_hi);
            $data['last_name_hi']   = $this->ReturnHTMLSecureString($last_name_hi);
            $data['desig_name']     = $this->ReturnHTMLSecureString($desig_name);
            //$data['last_name']   = $this->ReturnHTMLSecureString($last_name);
            return $data;
            }
        } 
        return false;
    }
    public function GenerateJWTtoken($userdetails)
    {
    $jwt_params = parse_ini_file( __DIR__ . '"jwt.ini', false );
    $maxtimeoutseconds=(isset($jwt_params['maxtimeoutseconds'])&&!empty($jwt_params['maxtimeoutseconds']))?$jwt_params['maxtimeoutseconds']:60*60;
    $key = $this->secretkey; //SecretKey
    $issued_at =   time();
    $application = $this->ApplicationAccessGivenByUser($userdetails['user_id'],2);
    $token = array(
         "iat" => $issued_at,
         "exp" => $issued_at + $maxtimeoutseconds,
         "iss" => "http://localhost/serv", //Add 
         "data" => array(
            //  "id" => $userdetails['user_id'],
            //  "designation" => $userdetails['designation'],
            //  "cadre_id" => $userdetails['cadre_id'],
            //  "servicecode" => $userdetails['servicecode'],
            //  "phoneno" => $userdetails['phoneno'],
            //  "batch" => $userdetails['batch'],
            //  "address" => $userdetails['address'],
            //  "username" => $userdetails['username'],
            //  "email" => $userdetails['email'],
            //  "mobile" => $userdetails['mobile'],
            //  "initial_name" => $userdetails['initial_name'],
            //  "officer" => $userdetails['officer'],
            //  "firstname" => $userdetails['first_name'],
            //  "lastname" => $userdetails['last_name'],
            //  "first_name_hi" => $userdetails['first_name_hi'],
            //  "last_name_hi" => $userdetails['last_name_hi'],
            //  "desig_name" => $userdetails['desig_name'],
            //  "application" => $application
            "phone_number" => $userdetails['phone_number']
            
         )
        );
        // set response code
        http_response_code(200);
        // generate jwt
        $jwt = JWT::encode($token, $key);
       /* echo json_encode(
                array(
                    "message" => "Successful login.",
                    "jwt" => $jwt
                )
            ); */
    
    return $jwt;    
    }
    
    public function GetUserDetailsFromJWTToken($jwt)
    {
        $secretKey = $this->secretkey; //SecretKey
        $ApiSharedKey = $this->apisharedkey; //SharedKey
        //echo json_encode($jwt);
        $token = JWT::decode($jwt, $secretKey, array('HS256'));
        $userDetails = $token->data;
        $uid=$userDetails->id;
        $designation=$userDetails->designation;
        $cadre_id=$userDetails->cadre_id;
        $servicecode= $userDetails->servicecode;
        $phoneno=$userDetails->phoneno;
        $batch=$userDetails->batch;
        $address= $userDetails->address;
        $username=$userDetails->username;
        $uemail= $userDetails->email;
        $mobile=$userDetails->mobile;
        $initial_name=$userDetails->initial_name;
        $officer= $userDetails->officer;
        $ufname=$userDetails->firstname;
        $lastname=$userDetails->lastname;
        $first_name_hi=$userDetails->first_name_hi;
        $last_name_hi= $userDetails->last_name_hi;
        $desig_name = $userDetails->desig_name;
        
        
        if(isset($uid) && !empty($uid) && isset($ufname) && !empty($ufname) && isset($uemail) && !empty($uemail)){ 
           
            $encrptedUserDetails=$this->GetEncryptedUserDetails($userDetails);
            return $encrptedUserDetails;   
        }
        else{
            return false;
        }
    return false;
    }
    public function ValidateJWTToken($jwt)
    {
        $secretKey = $this->secretkey; //SecretKey
        $ApiSharedKey = $this->apisharedkey; //SharedKey
        //echo json_encode($jwt);
        $token = JWT::decode($jwt, $secretKey, array('HS256'));
        $userDetails = $token->data;
        $uid=$userDetails->id;
        $username=$userDetails->username;
        if(isset($uid) && !empty($uid) && isset($username) && !empty($username)){ 
           
            return $this->ValidateUserDetails($uid,$username);
        }
        else{
            return false;
        }
    return false;
    }
    
    public function GetEncryptedJWTTokenStrinngForSSO($userdetails,$timestamp,$nonce,$encryptionAlgo="aes-128-gcm")
    {
            $functionName='verifyloginfromencryptedtoken';
            $encTokenString=false;
            $jwtToken=$this->GenerateJWTtoken($userdetails);
            if (in_array($encryptionAlgo, openssl_get_cipher_methods()))
            {
                $tokenString= $jwtToken.":".$userdetails['username'].':'.$timestamp.":".$nonce;
                $encTokenString= openssl_encrypt($tokenString, $encryptionAlgo, $this->apisharedkey, $options=0, $this->apisharediv,$tag);
                $tokenStringHash=base64_encode(hash_hmac('sha256', $tokenString, base64_decode($this->apisharedkey),true));
                $encTokenString=$encTokenString.":". base64_encode($tag).":".$tokenStringHash;
                $encTokenString= base64_encode($encTokenString);
                $ip = $_SERVER['REMOTE_ADDR'];
                $this->writeServiceLogs($functionName, $userdetails, $tokenString, false, $ip);
            }
        return $encTokenString;  
    }

    public function GetEncryptedUserDetails($userDetails)
    {
        $encrypFunction=function(&$value,$key,$secretData=array(),$encryptionAlgo="aes-128-gcm")
        {
            //$value=$this->EncryptedData($value,$secretKey);
            if (in_array($encryptionAlgo, openssl_get_cipher_methods()))
            {
                //$ivlen = openssl_cipher_iv_length($encryptionAlgo);
                //$iv = openssl_random_pseudo_bytes($ivlen);
                $tag="";
                $iv=$secretData['apisharediv'];
                $value= openssl_encrypt($value, $encryptionAlgo, $secretData['apisharedkey'], $options=0, $iv,$tag);
                $value= utf8_encode($value).'(.)'.utf8_encode($tag);
                
            }
        };
        if(isset($userDetails) || $userDetails!=false){
            //$uid = $userDetails->id;
          $secretData=array('apisharedkey'=>$this->apisharedkey,'apisharediv'=>$this->apisharediv);
          array_walk_recursive($userDetails, $encrypFunction,$secretData);
        }
        return $userDetails;  
    }

    private function GetSQLValueString($theValue, $theType, $theDefinedValue = "", $theNotDefinedValue = "") 
    {
    $theValue = html_entity_decode($theValue, ENT_QUOTES, 'ISO-8859-1');
    //$theValue=htmlspecialchars_decode($theValue);
    if (PHP_VERSION < 6) {
        $theValue = get_magic_quotes_gpc() ? stripslashes($theValue) : $theValue;
    }

    //$theValue=html_entity_decode($theValue,'','UTF-8');
    $theValue = function_exists("mysqli_real_escape_string") ? mysqli_real_escape_string($this->mysqli,$theValue) : mysqli_escape_string($this->mysqli,$theValue);

    $theValue = trim($theValue);


    switch ($theType) {
        case "text": {
                $theValue = filter_var($theValue, FILTER_SANITIZE_STRING, FILTER_FLAG_NO_ENCODE_QUOTES);
                $theValue = str_replace("'", '"', $theValue);
                $theValue = str_replace("--", "", $theValue);
                $theValue = str_replace(";", ",", $theValue);

                $theValue = ($theValue != "") ? "'" . $theValue . "'" : "NULL";
                break;
            }
        case "long":
        case "int": {

                $theValue = ($theValue != "" && is_numeric($theValue)) ? intval($theValue) : "NULL";
                break;
            }
        case "double":
            $theValue = ($theValue != "" && is_numeric($theValue)) ? doubleval($theValue) : "NULL";
            break;
        case "date": {
                $theValue = filter_var($theValue, FILTER_SANITIZE_STRING, FILTER_FLAG_STRIP_HIGH | FILTER_FLAG_STRIP_LOW);
                $theValue = str_replace("'", '"', $theValue);
                $theValue = str_replace("--", "", $theValue);
                $theValue = str_replace(";", ",", $theValue);

                $theValue = ($theValue != "") ? "'" . $theValue . "'" : "NULL";
                break;
            }
        case "defined":
            $theValue = ($theValue != "") ? $theDefinedValue : $theNotDefinedValue;
            break;
    }
    return $theValue;
     }
     
    private  function GetSQLValueStringBind($theValue, $theType, $theDefinedValue = "", $theNotDefinedValue = "") 
    {
    
    $theValue = html_entity_decode($theValue, ENT_QUOTES, 'UTF-8');
    //$theValue=htmlspecialchars_decode($theValue);
    if (PHP_VERSION < 6) {
        $theValue = get_magic_quotes_gpc() ? stripslashes($theValue) : $theValue;
    }

    $theValue = function_exists("mysqli_real_escape_string") ? mysqli_real_escape_string($this->mysqli,$theValue) : mysqli_escape_string($this->mysqli,$theValue);

    $theValue = trim($theValue);


    switch ($theType) {
        case "text": {
                $theValue = filter_var($theValue, FILTER_SANITIZE_STRING, FILTER_FLAG_NO_ENCODE_QUOTES);
                $theValue = str_replace("'", '"', $theValue);
                $theValue = str_replace("--", "", $theValue);
                $theValue = str_replace(";", ",", $theValue);
               // if($theValue=null) $theValue='';

                $theValue = ($theValue != "") ? $theValue : NULL;
                break;
            }
        case "long":
        case "int": {

                $theValue = ($theValue != "" && is_numeric($theValue)) ? intval($theValue) : NULL;
                break;
            }
        case "double":
            $theValue = ($theValue != "" && is_numeric($theValue)) ? doubleval($theValue) : NULL;
            break;
        case "date": {
                $theValue = filter_var($theValue, FILTER_SANITIZE_STRING, FILTER_FLAG_STRIP_HIGH | FILTER_FLAG_STRIP_LOW);
                $theValue = str_replace("'", '"', $theValue);
                $theValue = str_replace("--", "", $theValue);
                $theValue = str_replace(";", ",", $theValue);

                $theValue = ($theValue != "") ? $theValue  : NULL;
                //pad($theValue);
                break;
            }
        case "defined":
            $theValue = ($theValue != "") ? $theDefinedValue : $theNotDefinedValue;
            break;
    }
    return $theValue;
    }
    
    public function writeServiceLogs($functionName,$parameters, $response,$exception,$ip) 
    {
            
            if($parameters!=NULL)
            {
                if(is_array($parameters))
                {
                  $parametersstring= http_build_query($parameters, 'MyVar_');    
                }
                elseif(is_object($parameters))
                {
                    $parametersstring= http_build_query($parameters, 'MyVarObj_');
                }
                elseif(is_string($parameters))
                {
                    $parametersstring= $parameters;
                }
                else 
                {
                    $parametersstring='ERROR';
                }
            }
            else
            {
                $parametersstring=NULL;
            }

        if($response!=NULL)
            {
                if(is_array($response))
                {
                   $responsestring= http_build_query($response, 'MyVar_');  
                }
                else
                {
                   if(is_string($response))
                   {
                       $responsestring=$response;
                   }
                   else 
                   {
                       $responsestring='ERROR';
                   }

                }
            }
            else
            {
                $responsestring=NULL;
            }
        if($exception!=NULL)
            {

            if(is_array($exception))
            {
                $exceptionstring= http_build_query($exception, 'MyVar_');  
            }
            else
            {
               if(is_string($exception))
               {

                  $exceptionstring=$exception;
               }
               else 
               {
                   $exceptionstring='ERROR';
               }

            }
            }
            else
            {    $exceptionstring=NULL;
            }
        if($stmt=$this->mysqli->prepare("INSERT INTO `rest_services_log` (
        `applicationid`,
        `functionname`,
        `parameterstring`,
        `responsestring`,
        `exception`,
        `IP`)
         VALUES (?,?,?,?,?,?)"))
                {
                    $stmt->bind_param('isssss', $this->GetSQLValueStringBind(!is_null($this->applicationid)?$this->applicationid:0 ,"int"),
                                                $this->GetSQLValueStringBind($functionName,"text"),
                                                $this->GetSQLValueStringBind($parametersstring,"text"),
                                                $this->GetSQLValueStringBind($responsestring,"text"),
                                                $this->GetSQLValueStringBind($exceptionstring,"text"),
                                                $this->GetSQLValueStringBind($ip,"text")); 
                    // Execute the prepared query.
                    $stmt->execute();
               }
    }
    
    public function ApplicationAccessGivenByUser($userid , $type)
    {
          $query = sprintf("SELECT group_concat(am.application_keyword) as application_name FROM 
                    role_application_access_mapping as raam
                    JOIN role_master rm ON raam.role_id=rm.role_id
                    JOIN user_role_matrix as urm ON urm.role_id=raam.role_id
                    LEFT join application_master as am on am.id = raam.application_id
                    where am.application_type=$type and urm.active=1 and  raam.active=1 
                    and rm.active=1 and am.active=1 and urm.user_id=$userid ");
    if ($stmt = $this->mysqli->prepare($query)) {
        $stmt->execute();
        $stmt->store_result();
        $stmt->bind_result($applicationname);
        while($stmt->fetch()){
            $application  =   explode(",",$applicationname);  // Application Role Name 
        }
        return $application;
    }else{
        return false;
    }
        
    }
    
    /* validation */
    public function ReturnHTMLSecureString($string, $flags=ENT_COMPAT,$encoding='')
    {
        if($flags===false)
        {
            $secureString = htmlentities($string);   
        }
        else
        {
        $secureString = htmlentities($string,$flags,$encoding);   
        }
        if($secureString!=''&&$secureString!=NULL&&$secureString!=null)
        return $secureString;

        return '';
    }

      public function VerifySignature($clientAppId,$signature,$httpMethod,$absolutePath,$nonce, $timestamp,$jwtToken=false) {
        $string = $clientAppId.$httpMethod. strtolower($absolutePath).$timestamp.$nonce.($jwtToken!==false?$jwtToken:'');  
        $calcSign = base64_encode(hash_hmac('sha256', $string, base64_decode($this->apisharedkey),true));
        if(strcmp($calcSign,$signature)==0){
          return true;  
        }else{
            return false;
        }
    }

}

?>