from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class OperationSpec:
    name: str
    query: str
    kind: Literal["query", "mutation"] = "query"


FETCH_ALL_INTERNET_EQUIPMENT = OperationSpec(
    name="fetchAllInternetEquipment",
    kind="query",
    query="""query fetchAllInternetEquipment {
  equipment {
    allEquipment(filter: {linesOfBusiness: {includesAny: [INTERNET]}}) {
      linesOfBusiness
      id
      nickname
      model
      equipmentType
      manufacturer
      supportedFeatures
      firmwareVersion
      serialNumber
      components {
        modem {
          docsisCapability
          wanIpV4Address
          lanIpV4Address
          macAddress
          componentCategory
        }
        router {
          wanIpV4Address
          wanIpV6Address
          sourceAcs
          macAddress
          componentCategory
          accessPoints {
            radios {
              frequencyBand
            }
            password
            ssid
            id
          }
        }
        pod {
          connectedDeviceCount
          componentCategory
        }
      }
      failover {
        lastFailoverStartDateTime
        status
      }
      connectionPriority
      equipmentImages {
        thumbnail
        original
        description
      }
      supportLinksByLineOfBusiness {
        internet {
          rebootArticleOrAction {
            uri
          }
          userManual {
            uri
          }
          supportArticle {
            uri
          }
        }
      }
    }
  }
}""",
)

FETCH_ALL_EQUIPMENT = OperationSpec(
    name="fetchAllEquipment",
    kind="query",
    query="""query fetchAllEquipment($filter: EquipmentFilterInput) {
  equipment {
    allEquipment(filter: $filter) {
      componentCategories
      equipmentType
      id
      linesOfBusiness
      manufacturer
      foundInCms
      model
      nickname
      ownership
      serialNumber
      firmwareVersion
      supportedFeatures
      analyticsEncryptedMac
      featureSupport {
        connectionState
        nickname
        reboot
      }
      equipmentImages {
        description
        icon
        original
        preview
        thumbnail
        view
      }
      components {
        modem {
          docsisCapability
          wanIpV4Address
          lanIpV4Address
          macAddress
          componentCategory
        }
        setTopBox {
          isWorldbox
          componentCategory
          macAddress
          lanIpV4Address
        }
        router {
          wanIpV4Address
          wanIpV6Address
          sourceAcs
          macAddress
          componentCategory
          accessPoints {
            radios {
              frequencyBand
            }
            password
            ssid
            id
          }
        }
        pod {
          connectedDeviceCount
          componentCategory
        }
      }
    }
  }
}""",
)

FETCH_ALL_NETWORK_EQUIPMENT = OperationSpec(
    name="fetchAllNetworkEquipment",
    kind="query",
    query="""query fetchAllNetworkEquipment(
  $filter: EquipmentFilterInput,
  $additionalNetworkEnabled: Boolean!,
  $smartSteeringEnabled: Boolean!,
  $wifiCompleteBatteryBackupEnabled: Boolean!,
  $isSelfInstallWifi7BackupEnabled: Boolean!,
  $isThreadNetworkEnabled: Boolean!,
  $isWifiCoverageEnabled: Boolean!
) {
  allCustomerPremisesNetworks {
    allEquipment {
      id
      networkId
      equipmentType
      featureSupport {
        ...FeatureSupport
      }
      components {
        router {
          ...RouterComponent
        }
        modem {
          ...ModemComponent
        }
        pod {
          ...PodComponent
        }
      }
      failover {
        ...EquipmentFailoverDetails
      }
      nickname
      model
      manufacturer
      ownership
      supportedFeatures
      firmwareVersion
      serialNumber
      connectionPriority
      equipmentImages {
        ...EquipmentImage
      }
      supportLinksByLineOfBusiness {
        ...EquipmentSupportLinksByLineOfBusiness
      }
      analyticsEncryptedMac
    }
    id
    hotSpot {
      status
    }
  }
  equipment {
    allEquipment(filter: $filter) {
      id
      networkId
      equipmentType
      featureSupport {
        ...FeatureSupport
      }
      components {
        router {
          ...RouterComponent
        }
        modem {
          ...ModemComponent
        }
        pod {
          ...PodComponent
        }
      }
      failover {
        ...EquipmentFailoverDetails
      }
      nickname
      model
      ownership
      manufacturer
      supportedFeatures
      firmwareVersion
      serialNumber
      connectionPriority
      equipmentImages {
        ...EquipmentImage
      }
      supportLinksByLineOfBusiness {
        ...EquipmentSupportLinksByLineOfBusiness
      }
      analyticsEncryptedMac
    }
  }
}

fragment FeatureSupport on EquipmentFeatureSupportMap {
  staticIp
  additionalNetwork
  smartSteering @include(if: $smartSteeringEnabled)
  cellularNetworkBackup @include(if: $wifiCompleteBatteryBackupEnabled)
  getAccessPoints
  updateAccessPoints
  threadNetwork @include(if: $isThreadNetworkEnabled)
  wifiCoverage @include(if: $isWifiCoverageEnabled)
  reboot
  nickname
  connectionState
  updateDnsConfiguration
  updateUpnpConfiguration
}

fragment RouterComponent on RouterComponent {
  wanIpV4Address
  wanIpV6Address
  accessPoints {
    ...AccessPoint
  }
  upnp {
    enabled
  }
  dns {
    ...RouterConfigurationDns
  }
  macAddress
  backupUnit @include(if: $isSelfInstallWifi7BackupEnabled) {
    cellularConnection {
      activationStatus
      firstAssociatedWithAccountTimestamp
    }
  }
  backupUnit @include(if: $wifiCompleteBatteryBackupEnabled) {
    powerSource {
      powerSourceInUse
    }
    cellularConnection {
      isReady
      isInUse
      signalStrength
      dataUsage {
        currentPeriodUsage
        limit
        unit
      }
    }
  }
  threadNetwork @include(if: $isThreadNetworkEnabled) {
    radioState
    configuration {
      source
      channel
      extendedPanId
      networkKey
      networkName
      panId
      isDefaultConfig
    }
  }
  componentCategory
  sourceAcs
  managementStatus
  additionalNetwork @include(if: $additionalNetworkEnabled) {
    ...AdditionalNetwork
  }
  wifiServiceBillerPosture
}

fragment AccessPoint on AccessPoint {
  password
  ssid
  id
  radios {
    frequencyBand
  }
}

fragment RouterConfigurationDns on RouterConfigurationDns {
  customDnsEnabled
  primaryDns
  secondaryDns
}

fragment AdditionalNetwork on AdditionalNetwork {
  broadcast
  enabled
  password
  ssid
}

fragment ModemComponent on ModemComponent {
  wanIpV4Address
  componentCategory
  macAddress
  docsisCapability
}

fragment PodComponent on PodComponent {
  componentCategory
  lanIpV4Address
  ipV6Address
  macAddress
  backhaul {
    connectionType
    connectedFrequency
  }
}

fragment EquipmentFailoverDetails on EquipmentFailoverDetails {
  lastFailoverStartDateTime
  status
}

fragment EquipmentImage on EquipmentImage {
  thumbnail
  original
  description
}

fragment EquipmentSupportLinksByLineOfBusiness on EquipmentSupportLinksByLineOfBusiness {
  internet {
    rebootArticleOrAction {
      uri
    }
    userManual {
      uri
    }
    supportArticle {
      uri
    }
  }
}""",
)

FETCH_EQUIPMENT_CONNECTION_STATE = OperationSpec(
    name="fetchEquipmentConnectionState",
    kind="query",
    query="""query fetchEquipmentConnectionState($equipmentId: ID!) {
  equipment {
    equipmentById(id: $equipmentId) {
      connectionState
    }
  }
}""",
)

FETCH_ALL_EQUIPMENT_CONNECTION_STATE = OperationSpec(
    name="fetchAllEquipmentConnectionState",
    kind="query",
    query="""query fetchAllEquipmentConnectionState($filter: EquipmentFilterInput) {
  equipment {
    allEquipment(filter: $filter) {
      id
      connectionState
    }
  }
}""",
)

FETCH_ALL_NETWORK_EQUIPMENT_CONNECTION_STATE = OperationSpec(
    name="fetchAllNetworkEquipmentConnectionState",
    kind="query",
    query="""query fetchAllNetworkEquipmentConnectionState($filter: EquipmentFilterInput) {
  allCustomerPremisesNetworks {
    ...CustomerPremisesNetworkConnectionState
  }
  equipment {
    ...EquipmentConnectionState
  }
}

fragment CustomerPremisesNetworkConnectionState on CustomerPremisesNetwork {
  allEquipment {
    id
    connectionState
  }
  id
}

fragment EquipmentConnectionState on EquipmentQuery {
  allEquipment(filter: $filter) {
    id
    networkId
    connectionState
  }
}""",
)

FETCH_ROUTER_STATIC_IP = OperationSpec(
    name="fetchRouterStaticIP",
    kind="query",
    query="""query fetchRouterStaticIP {
  allCustomerPremisesNetworks {
    ...CustomerPremisesStaticIP
  }
}

fragment CustomerPremisesStaticIP on CustomerPremisesNetwork {
  allEquipment {
    id
    components {
      router {
        ...RouterStaticIP
      }
    }
  }
}

fragment RouterStaticIP on RouterComponent {
  staticIp {
    configuration {
      customerPrefConfigType
    }
    subnets {
      ...StaticIPSubnetDetails
    }
  }
}

fragment StaticIPSubnetDetails on StaticIpSubnetDetails {
  id
  baseAddress
  gatewayIpAddr
  length
  netmask
  useableIpAddr
}""",
)

GET_ROUTER_ACCESS_POINTS = OperationSpec(
    name="GetRouterAccessPoints",
    kind="query",
    query="""query GetRouterAccessPoints {
  equipment {
    allEquipment(filter: {componentCategories: {includesAny: [ROUTER]}}) {
      id
      components {
        router {
          macAddress
          accessPoints {
            radios {
              frequencyBand
            }
            password
            ssid
            id
          }
        }
      }
      featureSupport {
        updateAccessPoints
      }
    }
  }
}""",
)

REBOOT_EQUIPMENT = OperationSpec(
    name="RebootEquipment",
    kind="mutation",
    query="""mutation RebootEquipment(
  $equipmentId: ID!,
  $rebootEquipmentRequest: RebootEquipmentRequestInput
) {
  rebootEquipment(
    equipmentId: $equipmentId
    rebootEquipmentRequest: $rebootEquipmentRequest
  ) {
    isPollingSupported
    pollingGuidelines {
      featureToUseForPolling
      startDelaySeconds
      intervalSeconds
      durationSeconds
    }
  }
}""",
)

UPDATE_EQUIPMENT_NICKNAME = OperationSpec(
    name="updateEquipmentNickname",
    kind="mutation",
    query="""mutation updateEquipmentNickname($input: UpdateEquipmentNicknameInput!) {
  updateEquipmentNickname(input: $input) {
    equipmentId
    nickname
  }
}""",
)

UPDATE_POD_LED = OperationSpec(
    name="updatePodLed",
    kind="mutation",
    query="""mutation updatePodLed($input: UpdatePodLedInput!) {
  updatePodLed(input: $input) {
    mode
  }
}""",
)

INITIATE_SPEED_TEST = OperationSpec(
    name="InitiateSpeedTest",
    kind="mutation",
    query="""mutation InitiateSpeedTest($input: InitiateEquipmentSpeedTestInput!) {
  initiateSpeedTest(input: $input) {
    pollingGuidelines {
      durationSeconds
      featureToUseForPolling
      intervalSeconds
      startDelaySeconds
    }
    speedTestId
    status
  }
}""",
)

FETCH_SPEED_TEST_STATUS = OperationSpec(
    name="SpeedTestStatusEquipmentById",
    kind="query",
    query="""query SpeedTestStatusEquipmentById($equipmentByIdId: ID!, $speedTestId: String!) {
  equipment {
    equipmentById(id: $equipmentByIdId) {
      id
      speedTestDetail(speedTestId: $speedTestId) {
        error
        equipmentId
        speedTestId
        operationResults {
          operation
          status
          testTimestamp
          metrics {
            amount
            units
          }
        }
      }
    }
  }
}""",
)

FETCH_SPEED_TEST_HISTORY = OperationSpec(
    name="fetchSpeedTestHistory",
    kind="query",
    query="""query fetchSpeedTestHistory($numberOfTests: Int) {
  equipment {
    speedTestHistory(numberOfTests: $numberOfTests) {
      equipmentId
      equipmentType
      error
      operationResults {
        metrics {
          amount
          units
        }
        operation
        status
        testTimestamp
      }
      sourceSystem
      speedGoalAchieved {
        downloadSuccessPercentage
        isDownloadTestSucceed
        isSpeedTestSucceed
        uploadSuccessPercentage
        isUploadTestSucceed
      }
      speedTestId
      subscribedSpeed {
        downloadSpeed
        speedUnit
        uploadSpeed
      }
    }
  }
}""",
)

FETCH_SPEED_TEST_EQUIPMENT = OperationSpec(
    name="fetchSpeedTestEquipment",
    kind="query",
    query="""query fetchSpeedTestEquipment(
  $filter: EquipmentFilterInput,
  $wifiCompleteBatteryBackupEnabled: Boolean!
) {
  equipment {
    allEquipment(filter: $filter) {
      id
      featureSupport {
        speedTest
        cellularNetworkBackup @include(if: $wifiCompleteBatteryBackupEnabled)
      }
      connectionState
      ownership
      model
      equipmentType
      manufacturer
      components {
        router {
          backupUnit @include(if: $wifiCompleteBatteryBackupEnabled) {
            cellularConnection {
              isInUse
            }
          }
          sourceAcs
          managementStatus
          accessPoints {
            ssid
          }
        }
      }
      firmwareVersion
    }
  }
}""",
)

UPDATE_ROUTER_CONFIGURATION_DNS = OperationSpec(
    name="updateDnsConfiguration",
    kind="mutation",
    query="""mutation updateDnsConfiguration($input: UpdateRouterConfigurationDnsInput!) {
  updateRouterConfigurationDns(input: $input) {
    ...DnsConfigurationPayload
  }
}

fragment DnsConfigurationPayload on RouterConfigurationDnsPayload {
  customDnsEnabled
  primaryDns
  secondaryDns
}""",
)

UPDATE_ROUTER_CONFIGURATION_UPNP = OperationSpec(
    name="updateUpnpEnabled",
    kind="mutation",
    query="""mutation updateUpnpEnabled($input: UpdateRouterConfigurationUpnpInput!) {
  updateRouterConfigurationUpnp(input: $input) {
    enabled
  }
}""",
)

UPDATE_NETWORK_SECURITY = OperationSpec(
    name="updateNetworkSecurity",
    kind="mutation",
    query="""mutation updateNetworkSecurity(
  $networkSecurityToggleInput: NetworkSecurityToggleInput!
) {
  updateNetworkSecurity(networkSecurityToggleInput: $networkSecurityToggleInput) {
    enabled
    listenOnly
  }
}""",
)

UPDATE_NETWORK_HOTSPOT = OperationSpec(
    name="updateSmnbEnabled",
    kind="mutation",
    query="""mutation updateSmnbEnabled($networkHotSpotToggleInput: NetworkHotSpotToggleInput!) {
  updateNetworkHotSpot(networkHotSpotToggleInput: $networkHotSpotToggleInput)
}""",
)

ENABLE_THREAD_NETWORK_RADIO = OperationSpec(
    name="enableThreadNetworkRadio",
    kind="mutation",
    query="""mutation enableThreadNetworkRadio($input: EnableThreadNetworkRadioInput!) {
  equipmentMutations {
    enableThreadNetworkRadio(input: $input) {
      success
    }
  }
}""",
)

DISABLE_THREAD_NETWORK_RADIO = OperationSpec(
    name="disableThreadNetworkRadio",
    kind="mutation",
    query="""mutation disableThreadNetworkRadio($input: DisableThreadNetworkRadioInput!) {
  equipmentMutations {
    disableThreadNetworkRadio(input: $input) {
      success
    }
  }
}""",
)

SMART_STEER_ALL = OperationSpec(
    name="SmartSteerDevices",
    kind="mutation",
    query="""mutation SmartSteerDevices($input: SmartSteerInput!) {
  connectedDevicesMutations {
    smartSteerAll(input: $input) {
      success
    }
  }
}""",
)

UPDATE_ROUTER_ALL_ACCESS_POINTS = OperationSpec(
    name="UpdateRouterAllAccessPoints",
    kind="mutation",
    query="""mutation UpdateRouterAllAccessPoints($input: UpdateRouterAllAccessPointsInput!) {
  updateRouterAllAccessPoints(input: $input) {
    accessPoints {
      id
      ssid
      securityMode
      password
      radios {
        frequencyBand
        channel
        operatingStandards
      }
    }
    equipmentId
  }
}""",
)

UPDATE_ROUTER_ACCESS_POINTS = OperationSpec(
    name="UpdateEquipmentRouterAccessPoints",
    kind="mutation",
    query="""mutation UpdateEquipmentRouterAccessPoints(
  $updateRouterAccessPointsInput: UpdateRouterAccessPointsInput!
) {
  updateRouterAccessPoints(input: $updateRouterAccessPointsInput) {
    equipmentId
  }
}""",
)

CREATE_ADDITIONAL_NETWORK = OperationSpec(
    name="createAdditionalNetwork",
    kind="mutation",
    query="""mutation createAdditionalNetwork($input: CreateAdditionalNetworkInput!) {
  equipmentMutations {
    createAdditionalNetwork(input: $input) {
      additionalNetwork {
        ...AdditionalNetwork
      }
    }
  }
}

fragment AdditionalNetwork on AdditionalNetwork {
  broadcast
  enabled
  password
  ssid
}""",
)

UPDATE_ADDITIONAL_NETWORK = OperationSpec(
    name="updateAdditionalNetwork",
    kind="mutation",
    query="""mutation updateAdditionalNetwork($input: UpdateAdditionalNetworkInput!) {
  equipmentMutations {
    updateAdditionalNetwork(input: $input) {
      additionalNetwork {
        ...AdditionalNetwork
      }
    }
  }
}

fragment AdditionalNetwork on AdditionalNetwork {
  broadcast
  enabled
  password
  ssid
}""",
)

DELETE_ADDITIONAL_NETWORK = OperationSpec(
    name="deleteAdditionalNetwork",
    kind="mutation",
    query="""mutation deleteAdditionalNetwork($input: DeleteAdditionalNetworkInput!) {
  equipmentMutations {
    deleteAdditionalNetwork(input: $input) {
      success
    }
  }
}""",
)

FETCH_ALL_NETWORK_DEVICES = OperationSpec(
    name="fetchAllNetworkDevices",
    kind="query",
    query="""query fetchAllNetworkDevices(
  $threatsToggle: Boolean!,
  $scheduleEnabled: Boolean!,
  $includeWifiCoverage: Boolean!,
  $includeExtenderCoverage: Boolean!
) {
  allCustomerPremisesNetworks {
    ...NetworkDevice
  }
}

fragment NetworkDevice on CustomerPremisesNetwork {
  id
  security @include(if: $threatsToggle) {
    ...NetworkSecurity
  }
  devices {
    ...Device
    threats @include(if: $threatsToggle) {
      ...NetworkSecurityThreat
    }
    schedule @include(if: $scheduleEnabled) {
      ...InternetAccessPolicySchedule
    }
    groups {
      ...DeviceGroup
    }
  }
  wifiCoverage @include(if: $includeWifiCoverage) {
    currentWifiCoverage {
      deviceCount
      devices {
        id
        currentWifiCoverageScore
      }
      extenders @include(if: $includeExtenderCoverage) {
        id
        currentWifiCoverageScore
      }
      extenderCount @include(if: $includeExtenderCoverage)
    }
  }
}

fragment NetworkSecurity on NetworkSecurity {
  status {
    enabled
    listenOnly
  }
  threats {
    ...NetworkSecurityThreat
  }
}

fragment NetworkSecurityThreat on NetworkSecurityThreat {
  threatId
  action
  customerAction
  description
  deviceId
  deviceMacAddress
  endedAt
  startedAt
  level
  type
  severity
  threatUrl
  remotePort
  remoteIp
}

fragment Device on Device {
  id
  ssid
  macAddress
  routerId
  displayName
  deviceState
  connectionHealth {
    status
    score
  }
  iconReference
  dhcpAddressV4
  dhcpReservation {
    deviceMacAddress
    dhcpAddressV4
    portForwards {
      name
      portExternal
      portInternal
      protocol
    }
  }
  connectionType
  hostName
  advancedId {
    model
    accuracyLevel
  }
  icons {
    x3
  }
  networkType
  firstSeenTimestamp
  lastSeenTimestamp
  pauseStartTimestamp
  wifiRadioFrequency
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}

fragment DeviceGroup on DeviceGroup {
  id
  name
  deviceCount
}""",
)

FETCH_DEVICE_STATUS_DETAILS = OperationSpec(
    name="fetchDeviceStatusDetails",
    kind="query",
    query="""query fetchDeviceStatusDetails($deviceMacAddress: String!, $routerId: String) {
  device(deviceMacAddress: $deviceMacAddress, routerId: $routerId) {
    ...DeviceStatusDetails
  }
}

fragment DeviceStatusDetails on Device {
  id
  routerId
  macAddress
  deviceState
  firstSeenTimestamp
  lastSeenTimestamp
  pauseStartTimestamp
}""",
)

FETCH_ALL_DEVICE_GROUPS = OperationSpec(
    name="fetchAllDeviceGroups",
    kind="query",
    query="""query fetchAllDeviceGroups($routerId: String, $isScheduleEnabled: Boolean!) {
  deviceGroups(routerId: $routerId) {
    ...DeviceGroupDetails
  }
}

fragment DeviceGroupDetails on DeviceGroup {
  id
  routerId
  name
  deviceCount
  devices {
    id
  }
  internetAccessPolicy {
    ...InternetAccessPolicy
  }
}

fragment InternetAccessPolicy on InternetAccessPolicy {
  reason
  state
  schedule @include(if: $isScheduleEnabled) {
    ...InternetAccessPolicySchedule
  }
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}""",
)

FETCH_GROUP_DETAILS = OperationSpec(
    name="fetchGroupDetails",
    kind="query",
    query="""query fetchGroupDetails(
  $groupId: ID!,
  $routerId: String,
  $isScheduleEnabled: Boolean!
) {
  deviceGroup(groupId: $groupId, routerId: $routerId) {
    ...DeviceGroupDetails
  }
}

fragment DeviceGroupDetails on DeviceGroup {
  id
  routerId
  name
  deviceCount
  devices {
    id
  }
  internetAccessPolicy {
    ...InternetAccessPolicy
  }
}

fragment InternetAccessPolicy on InternetAccessPolicy {
  reason
  state
  schedule @include(if: $isScheduleEnabled) {
    ...InternetAccessPolicySchedule
  }
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}""",
)

UPDATE_DEVICE = OperationSpec(
    name="updateDeviceName",
    kind="mutation",
    query="""mutation updateDeviceName($input: UpdateDeviceInput!) {
  updateDevice(input: $input) {
    device {
      displayName
    }
  }
}""",
)

REMOVE_DEVICE = OperationSpec(
    name="removeDevice",
    kind="mutation",
    query="""mutation removeDevice($input: RemoveDeviceInput!) {
  removeDevice(input: $input) {
    id
  }
}""",
)

SET_INTERNET_ACCESS_POLICY_STATE = OperationSpec(
    name="updateDeviceStatus",
    kind="mutation",
    query="""mutation updateDeviceStatus($input: SetInternetAccessPolicyStateInput!) {
  setInternetAccessPolicyState(input: $input) {
    state
  }
}""",
)

SET_GROUP_ACCESS_POLICY_STATE = OperationSpec(
    name="updateGroupStatus",
    kind="mutation",
    query="""mutation updateGroupStatus($input: SetInternetAccessPolicyStateInput!) {
  setInternetAccessPolicyState(input: $input) {
    state
  }
}""",
)

SET_INTERNET_ACCESS_POLICY_SCHEDULE = OperationSpec(
    name="updateDeviceSchedule",
    kind="mutation",
    query="""mutation updateDeviceSchedule($input: SetInternetAccessPolicyScheduleInput!) {
  setInternetAccessPolicySchedule(input: $input) {
    ...InternetAccessPolicySchedule
  }
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}""",
)

CREATE_DEVICE_SCHEDULE = OperationSpec(
    name="createDeviceSchedule",
    kind="mutation",
    query="""mutation createDeviceSchedule($input: SetInternetAccessPolicyScheduleInput!) {
  setInternetAccessPolicySchedule(input: $input) {
    ...InternetAccessPolicySchedule
  }
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}""",
)

CREATE_GROUP_SCHEDULE = OperationSpec(
    name="createGroupSchedule",
    kind="mutation",
    query="""mutation createGroupSchedule($input: SetInternetAccessPolicyScheduleInput!) {
  setInternetAccessPolicySchedule(input: $input) {
    ...InternetAccessPolicySchedule
  }
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}""",
)

UPDATE_GROUP_SCHEDULE = OperationSpec(
    name="updateGroupSchedule",
    kind="mutation",
    query="""mutation updateGroupSchedule($input: SetInternetAccessPolicyScheduleInput!) {
  setInternetAccessPolicySchedule(input: $input) {
    ...InternetAccessPolicySchedule
  }
}

fragment InternetAccessPolicySchedule on InternetAccessPolicySchedule {
  name
  enabled
  startTime
  endTime
  timezone
  daysOfWeek
}""",
)

CREATE_DEVICE_GROUP = OperationSpec(
    name="CreateDeviceGroup",
    kind="mutation",
    query="""mutation CreateDeviceGroup($input: CreateDeviceGroupInput!) {
  createDeviceGroup(input: $input) {
    deviceGroup {
      id
      deviceCount
      name
      routerId
      internetAccessPolicy {
        state
        reason
        schedule {
          daysOfWeek
          enabled
          endTime
          name
          startTime
          timezone
        }
      }
      devices {
        id
      }
    }
  }
}""",
)

UPDATE_DEVICE_GROUP = OperationSpec(
    name="UpdateDeviceGroup",
    kind="mutation",
    query="""mutation UpdateDeviceGroup($input: UpdateDeviceGroupInput!) {
  updateDeviceGroup(input: $input) {
    deviceGroup {
      id
      deviceCount
      name
      routerId
      internetAccessPolicy {
        state
        reason
        schedule {
          daysOfWeek
          enabled
          endTime
          name
          startTime
          timezone
        }
      }
      devices {
        id
      }
    }
  }
}""",
)

DELETE_DEVICE_GROUP = OperationSpec(
    name="DeleteDeviceGroup",
    kind="mutation",
    query="""mutation DeleteDeviceGroup($input: DeleteDeviceGroupInput!) {
  deleteDeviceGroup(input: $input) {
    id
    routerId
  }
}""",
)

GET_PORT_FORWARD = OperationSpec(
    name="getPortForward",
    kind="query",
    query="""query getPortForward($deviceMacAddress: String!, $routerId: String) {
  portForwards(deviceMacAddress: $deviceMacAddress, routerId: $routerId) {
    name
    protocol
    portExternal
    portInternal
  }
}""",
)

CREATE_OR_UPDATE_DHCP_RESERVATION = OperationSpec(
    name="createOrUpdateDhcpReservation",
    kind="mutation",
    query="""mutation createOrUpdateDhcpReservation($input: CreateOrUpdateDhcpReservationInput!) {
  createOrUpdateDhcpReservation(input: $input) {
    dhcpReservation {
      deviceMacAddress
      dhcpAddressV4
      portForwards {
        name
        portExternal
        portInternal
        protocol
      }
      routerId
    }
  }
}""",
)

DELETE_DHCP_RESERVATION = OperationSpec(
    name="deleteDhcpReservation",
    kind="mutation",
    query="""mutation deleteDhcpReservation($input: DeleteDhcpReservationInput!) {
  deleteDhcpReservation(input: $input) {
    deviceMacAddress
  }
}""",
)

CREATE_PORT_FORWARD = OperationSpec(
    name="createPortForward",
    kind="mutation",
    query="""mutation createPortForward($input: CreatePortForwardInput!) {
  createPortForward(input: $input) {
    portForward {
      name
      protocol
      portExternal
      portInternal
    }
  }
}""",
)

UPDATE_PORT_FORWARD = OperationSpec(
    name="updatePortForward",
    kind="mutation",
    query="""mutation updatePortForward($input: UpdatePortForwardInput!) {
  updatePortForward(input: $input) {
    portForward {
      name
      protocol
      portExternal
      portInternal
    }
  }
}""",
)

DELETE_PORT_FORWARD = OperationSpec(
    name="deletePortForward",
    kind="mutation",
    query="""mutation deletePortForward($input: DeletePortForwardInput!) {
  deletePortForward(input: $input) {
    dhcpReservation {
      deviceMacAddress
      dhcpAddressV4
      portForwards {
        name
        portExternal
        portInternal
        protocol
      }
      routerId
    }
  }
}""",
)

SERVICE_PROBLEMS = OperationSpec(
    name="ServiceProblems",
    kind="query",
    query="""query ServiceProblems {
  serviceProblems {
    evtId
    pid
    originatingSystem
    problemType
    servicesAffected
    timeRaised
    estimatedResolution
    etrModified
    message
    status
    isCallbackEligible
    shortMessage
    outageCreditEligibility
    isOutageCreditEnrolled
    isOutageCallbackEnrolled
    outageCauseType
    outageDetail
  }
}""",
)

FETCH_AUTH_APPOINTMENTS = OperationSpec(
    name="FetchAuthAppointments",
    kind="query",
    query="""query FetchAuthAppointments {
  serviceAppointments {
    alert {
      sroType
      alertStatus
      appointmentStatus
      appointmentId
      serviceAddressTimeZone
      programType
    }
    appointments {
      apptId
      status
      workOrderType
      orderClass
      reasonCodes
      held
      pastEndTime
      creationDateTime
      schedule {
        startTime
        endTime
        timezone
      }
    }
  }
}""",
)

FETCH_ACCOUNT_BILLING = OperationSpec(
    name="FetchAccountV1Accounts",
    kind="query",
    query="""query FetchAccountV1Accounts($forceCacheSkip: Boolean) {
  viewer {
    account(forceCacheSkip: $forceCacheSkip) {
      id
      fqAccountId
      accountStatus
      accountType
      billerAccountStatus
      isSeasonalSuspend
      currentBalance
      currentBalanceMinusPendingPayments
      totalAmountDue
      pastDueAmount
      msaPastDueAmount
      pendingPaymentAmount
      dueDate
      monetaryStatus
      isDelinquent
      delinquencyStatus
      autoPay
      autoPayLocked
      autoPaySuspended
      firstAutopayDate
      paymentDateForAutopay
      upcomingAutopayChargeAmount
      debitDate
      lastPaymentAmount
      lastFuturePaymentDate
      cycleDay
      nextCycleDate
      accountMetadata {
        accountNumber
        divisionId
        billingId
      }
    }
  }
}""",
)

FETCH_ACCOUNT_STATUS = OperationSpec(
    name="fetchAccountStatus",
    kind="query",
    query="""query fetchAccountStatus {
  viewer {
    account {
      accountStatus
      accountMetadata {
        accountNumber
        divisionId
        billingId
      }
    }
  }
}""",
)

FETCH_ACCOUNT_GLOBAL = OperationSpec(
    name="fetchAccountGlobal",
    kind="query",
    query="""query fetchAccountGlobal {
  services {
    tv {
      isProvisioned
      accounts {
        provisionedStatus
      }
    }
    internet {
      isProvisioned
      accounts {
        provisionedStatus
      }
    }
    voice {
      isProvisioned
      accounts {
        provisionedStatus
      }
    }
    wifi {
      isProvisioned
      accounts {
        provisionedStatus
      }
    }
    secureConnect {
      isProvisioned
      accounts {
        provisionedStatus
      }
    }
    mobile {
      isProvisioned
      accounts {
        provisionedStatus
      }
    }
  }
}""",
)

FETCH_SPEED_TEST_PACKAGE_DETAILS = OperationSpec(
    name="fetchSpeedTestPackageDetails",
    kind="query",
    query="""query fetchSpeedTestPackageDetails {
  viewer {
    account {
      buyflow {
        session {
          sessionInfo {
            existingServicesAndEquipment {
              __typename
              ... on BuyflowCustomerInternetProduct {
                internetDownloadSpeed
                internetUploadSpeed
              }
              categoryType
              cmsEnrichment {
                generalDetails {
                  name
                }
                packageDetails {
                  productCaption
                }
              }
              name
              lineOfBusiness
            }
          }
        }
      }
    }
  }
}""",
)

FETCH_HISTORICAL_WIFI_COVERAGE = OperationSpec(
    name="fetchHistoricalWifiCoverage",
    kind="query",
    query="""query fetchHistoricalWifiCoverage {
  allCustomerPremisesNetworks {
    id
    wifiCoverage {
      historicalWifiCoverage {
        deviceCount
        devices {
          id
          historicalWifiCoverageScore
        }
        extenderCount
        extenders {
          id
          historicalWifiCoverageScore
        }
        lastCheckedTimestamp
        overallHistoricalWifiCoverageScore
        recommendation
      }
    }
  }
}""",
)

FETCH_T4_TIMEOUT_THRESHOLD_STATUS = OperationSpec(
    name="fetchT4TimeoutThresholdStatus",
    kind="query",
    query="""query fetchT4TimeoutThresholdStatus($filter: EquipmentFilterInput) {
  equipment {
    allEquipment(filter: $filter) {
      id
      components {
        modem {
          isT4TimeoutsThresholdReached
        }
      }
    }
  }
}""",
)

FETCH_ETHERNET_SPEED_CAPABILITY = OperationSpec(
    name="fetchEthernetSpeedCapability",
    kind="query",
    query="""query fetchEthernetSpeedCapability($filter: EquipmentFilterInput) {
  equipment {
    allEquipment(filter: $filter) {
      id
      equipmentType
      components {
        modem {
          isEthernetPortSpeedHealthy
        }
      }
    }
  }
}""",
)

FETCH_MODEM_SPEED_ACHIEVABLE = OperationSpec(
    name="fetchModemSpeedAchievable",
    kind="query",
    query="""query fetchModemSpeedAchievable($filter: EquipmentFilterInput) {
  equipment {
    allEquipment(filter: $filter) {
      id
      components {
        modem {
          isSpeedAchievable
        }
      }
    }
  }
}""",
)

FETCH_POST_OUTAGE_HOTLISTED_QUARANTINE_STATUS = OperationSpec(
    name="fetchPostOutageHotlistedQuarantineStatus",
    kind="query",
    query="""query fetchPostOutageHotlistedQuarantineStatus($filter: EquipmentFilterInput) {
  allCustomerPremisesNetworks {
    allEquipment(filter: $filter) {
      id
      components {
        modem {
          hotListedStatus
          quarantineStatus
        }
      }
    }
  }
}""",
)

OPERATIONS: dict[str, OperationSpec] = {
    op.name: op
    for op in (
        FETCH_ALL_INTERNET_EQUIPMENT,
        FETCH_ALL_EQUIPMENT,
        FETCH_ALL_NETWORK_EQUIPMENT,
        FETCH_EQUIPMENT_CONNECTION_STATE,
        FETCH_ALL_EQUIPMENT_CONNECTION_STATE,
        FETCH_ALL_NETWORK_EQUIPMENT_CONNECTION_STATE,
        FETCH_ROUTER_STATIC_IP,
        GET_ROUTER_ACCESS_POINTS,
        REBOOT_EQUIPMENT,
        UPDATE_EQUIPMENT_NICKNAME,
        UPDATE_POD_LED,
        INITIATE_SPEED_TEST,
        FETCH_SPEED_TEST_STATUS,
        FETCH_SPEED_TEST_HISTORY,
        FETCH_SPEED_TEST_EQUIPMENT,
        UPDATE_ROUTER_CONFIGURATION_DNS,
        UPDATE_ROUTER_CONFIGURATION_UPNP,
        UPDATE_NETWORK_SECURITY,
        UPDATE_NETWORK_HOTSPOT,
        ENABLE_THREAD_NETWORK_RADIO,
        DISABLE_THREAD_NETWORK_RADIO,
        SMART_STEER_ALL,
        UPDATE_ROUTER_ALL_ACCESS_POINTS,
        UPDATE_ROUTER_ACCESS_POINTS,
        CREATE_ADDITIONAL_NETWORK,
        UPDATE_ADDITIONAL_NETWORK,
        DELETE_ADDITIONAL_NETWORK,
        FETCH_ALL_NETWORK_DEVICES,
        FETCH_DEVICE_STATUS_DETAILS,
        FETCH_ALL_DEVICE_GROUPS,
        FETCH_GROUP_DETAILS,
        UPDATE_DEVICE,
        REMOVE_DEVICE,
        SET_INTERNET_ACCESS_POLICY_STATE,
        SET_GROUP_ACCESS_POLICY_STATE,
        SET_INTERNET_ACCESS_POLICY_SCHEDULE,
        CREATE_DEVICE_SCHEDULE,
        CREATE_GROUP_SCHEDULE,
        UPDATE_GROUP_SCHEDULE,
        CREATE_DEVICE_GROUP,
        UPDATE_DEVICE_GROUP,
        DELETE_DEVICE_GROUP,
        GET_PORT_FORWARD,
        CREATE_OR_UPDATE_DHCP_RESERVATION,
        DELETE_DHCP_RESERVATION,
        CREATE_PORT_FORWARD,
        UPDATE_PORT_FORWARD,
        DELETE_PORT_FORWARD,
        SERVICE_PROBLEMS,
        FETCH_AUTH_APPOINTMENTS,
        FETCH_ACCOUNT_BILLING,
        FETCH_ACCOUNT_STATUS,
        FETCH_ACCOUNT_GLOBAL,
        FETCH_SPEED_TEST_PACKAGE_DETAILS,
        FETCH_HISTORICAL_WIFI_COVERAGE,
        FETCH_T4_TIMEOUT_THRESHOLD_STATUS,
        FETCH_ETHERNET_SPEED_CAPABILITY,
        FETCH_MODEM_SPEED_ACHIEVABLE,
        FETCH_POST_OUTAGE_HOTLISTED_QUARANTINE_STATUS,
    )
}
