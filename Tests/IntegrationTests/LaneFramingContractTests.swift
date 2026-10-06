import PrivilegedIPC
import PrivilegedLaneProtocol
import Testing

@Test("test-lane helper framing cap equals the production wire cap")
func laneHelperFramingCapMatchesProduction() {
    #expect(LaneFramingContract.maximumHelperFrameBytes == PrivilegedIPCWireContract.maximumFrameBytes)
    #expect(LaneMessageKind.helperRequest.maximumBytes == PrivilegedIPCWireContract.maximumFrameBytes)
    #expect(LaneMessageKind.helperReply.maximumBytes == PrivilegedIPCWireContract.maximumFrameBytes)
}
