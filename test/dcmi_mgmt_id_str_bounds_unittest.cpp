#include <boost/asio/io_context.hpp>
#include <boost/asio/spawn.hpp>
#include <ipmid/api.hpp>

#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

// Definitions for the test-controllable D-Bus property store declared
// extern in the stub.
namespace ipmi
{
std::string setDbusPropertyStubValue;
std::string getDbusPropertyStubValue;
} // namespace ipmi

// Under test: setMgmntCtrlIdStr() from dcmihandler.cpp (libipmi20).
ipmi::RspType<uint8_t> setMgmntCtrlIdStr(ipmi::Context::ptr& ctx,
                                         uint8_t offset, uint8_t count,
                                         std::vector<char> data);

namespace
{

constexpr uint32_t sessionA = 0x1001;
constexpr uint32_t sessionB = 0x1002;

// Runs the handler inside a coroutine, as ipmid does, so it gets a real
// Context carrying a channel and session ID.
ipmi::RspType<uint8_t> setIdString(uint8_t offset, uint8_t count,
                                   std::vector<char> data,
                                   uint32_t sessionId = sessionA)
{
    boost::asio::io_context io;
    ipmi::RspType<uint8_t> rsp;
    boost::asio::spawn(
        io,
        [&](boost::asio::yield_context yield) {
            auto ctx = std::make_shared<ipmi::Context>(
                nullptr, ipmi::netFnGroup, 0,
                ipmi::dcmi::cmdSetMgmtCntlrIdString, 1, 1, sessionId,
                ipmi::Privilege::Admin, 0, 0, yield);
            rsp = setMgmntCtrlIdStr(ctx, offset, count, std::move(data));
        },
        [](std::exception_ptr e) {
            if (e)
            {
                std::rethrow_exception(e);
            }
        });
    io.run();
    return rsp;
}

class DcmiSetMgmtCtrlIdStrTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        // The handler keeps a multi-part write buffer between calls; a
        // terminal write of the empty string flushes whatever an earlier
        // test left in it.
        setIdString(0, 1, {'\0'});
        ipmi::setDbusPropertyStubValue.clear();
        ipmi::getDbusPropertyStubValue.clear();
    }
};

uint8_t responseLength(const ipmi::RspType<uint8_t>& rsp)
{
    const auto& payload = std::get<1>(rsp);
    EXPECT_TRUE(payload.has_value());
    return payload ? std::get<0>(*payload) : 0;
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, ZeroCountRejectedWithoutCrash)
{
    // count == 0 with no data must be rejected before the handler reads
    // data.back().
    auto rsp = setIdString(/*offset=*/0, /*count=*/0, {});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccReqDataLenInvalid);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, ZeroCountNonEmptyDataRejected)
{
    auto rsp = setIdString(/*offset=*/0, /*count=*/0, {'x'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccReqDataLenInvalid);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, CountDataSizeMismatchRejected)
{
    auto rsp = setIdString(/*offset=*/0, /*count=*/3, {'x', 'y'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccReqDataLenInvalid);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, NonTerminalWriteIsNotCommitted)
{
    // No trailing NUL: the bytes are buffered and HostName is untouched.
    auto rsp = setIdString(/*offset=*/0, /*count=*/3, {'b', 'm', 'c'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccSuccess);
    EXPECT_EQ(responseLength(rsp), 3);
    EXPECT_TRUE(ipmi::setDbusPropertyStubValue.empty());
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, ValidTerminalWriteOfEmptyStringAccepted)
{
    // The 'clear the string' flow per DCMI 1.5 6.4.6: a single NUL byte at
    // offset 0. Response length follows Table 6-11: offset 0 + count 1.
    ipmi::getDbusPropertyStubValue = "oldhost";
    ipmi::setDbusPropertyStubValue = "unchanged";
    auto rsp = setIdString(/*offset=*/0, /*count=*/1, {'\0'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccSuccess);
    EXPECT_EQ(responseLength(rsp), 1);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, NonTerminalWriteAtMaxLengthRejected)
{
    // A non-terminal write that would end exactly at the maximum length
    // has no room left for the required terminator.
    const uint8_t maxLen = 64;
    auto rsp = setIdString(/*offset=*/maxLen - 3, /*count=*/3, {'x', 'y', 'z'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccParmOutOfRange);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, MultiPartWriteCommitsOnTerminalWrite)
{
    ipmi::getDbusPropertyStubValue = "oldhost";

    auto rsp1 = setIdString(/*offset=*/0, /*count=*/4, {'n', 'e', 'w', '0'});
    ASSERT_EQ(std::get<0>(rsp1), ipmi::ccSuccess);
    EXPECT_TRUE(ipmi::setDbusPropertyStubValue.empty());

    auto rsp2 = setIdString(/*offset=*/4, /*count=*/2, {'x', '\0'});
    ASSERT_EQ(std::get<0>(rsp2), ipmi::ccSuccess);
    EXPECT_EQ(responseLength(rsp2), 6);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "new0x");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, MultiPartWriteSplitAtHyphenCommitsOnce)
{
    // hostnamed rejects a label that ends in '-', so the first 16-byte part
    // of "bmc-rack12-slot-04" must never reach HostName on its own.
    const std::string first = "bmc-rack12-slot-";
    auto rsp1 =
        setIdString(/*offset=*/0, /*count=*/16, {first.begin(), first.end()});
    ASSERT_EQ(std::get<0>(rsp1), ipmi::ccSuccess);
    EXPECT_TRUE(ipmi::setDbusPropertyStubValue.empty());

    auto rsp2 = setIdString(/*offset=*/16, /*count=*/3, {'0', '4', '\0'});
    ASSERT_EQ(std::get<0>(rsp2), ipmi::ccSuccess);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "bmc-rack12-slot-04");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, AbandonedWriteDoesNotPolluteNextSession)
{
    // Session A abandons a partial write; session B's fresh offset-0
    // terminal write must not have A's bytes prepended.
    auto rspA =
        setIdString(/*offset=*/0, /*count=*/4, {'a', 'a', 'a', 'a'}, sessionA);
    ASSERT_EQ(std::get<0>(rspA), ipmi::ccSuccess);

    auto rspB = setIdString(/*offset=*/0, /*count=*/2, {'b', '\0'}, sessionB);
    ASSERT_EQ(std::get<0>(rspB), ipmi::ccSuccess);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "b");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest,
       OffsetWriteSplicesCurrentHostnameAfterAbandonedWrite)
{
    // Session A abandons a partial write. Session B truncates the current
    // hostname at offset 3: it must splice into "bmc-host", the value Get MC
    // ID String returns, not into session A's leftover bytes.
    ipmi::getDbusPropertyStubValue = "bmc-host";
    auto rspA =
        setIdString(/*offset=*/0, /*count=*/4, {'a', 'a', 'a', 'a'}, sessionA);
    ASSERT_EQ(std::get<0>(rspA), ipmi::ccSuccess);

    auto rspB = setIdString(/*offset=*/3, /*count=*/1, {'\0'}, sessionB);
    ASSERT_EQ(std::get<0>(rspB), ipmi::ccSuccess);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "bmc");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, InterleavedWriteRestartsTheInterruptedOne)
{
    // Session B completes a write while session A is between parts. A's
    // next part must not be appended to B's bytes; it starts from the
    // hostname B committed, which is too short for offset 16.
    const std::string first(16, 'a');
    auto rspA1 = setIdString(/*offset=*/0, /*count=*/16,
                             {first.begin(), first.end()}, sessionA);
    ASSERT_EQ(std::get<0>(rspA1), ipmi::ccSuccess);

    auto rspB = setIdString(/*offset=*/0, /*count=*/2, {'b', '\0'}, sessionB);
    ASSERT_EQ(std::get<0>(rspB), ipmi::ccSuccess);
    ASSERT_EQ(ipmi::setDbusPropertyStubValue, "b");

    ipmi::getDbusPropertyStubValue = "b";
    auto rspA2 = setIdString(/*offset=*/16, /*count=*/2, {'z', '\0'}, sessionA);
    EXPECT_EQ(std::get<0>(rspA2), ipmi::ccParmOutOfRange);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "b");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, InteriorNulTerminalRejected)
{
    // A NUL before the final byte would be truncated by the D-Bus string
    // marshalling (strlen), so the stored value would not round-trip.
    auto rsp = setIdString(/*offset=*/0, /*count=*/4, {'a', '\0', 'b', '\0'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccReqDataLenInvalid);
    EXPECT_TRUE(ipmi::setDbusPropertyStubValue.empty());
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, InteriorNulNonTerminalRejected)
{
    auto rsp = setIdString(/*offset=*/0, /*count=*/4, {'a', '\0', 'b', 'c'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccReqDataLenInvalid);
    EXPECT_TRUE(ipmi::setDbusPropertyStubValue.empty());
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, AppendAtExactEndAccepted)
{
    // offset == current length is a pure append, the valid side of the
    // offset fence.
    ipmi::getDbusPropertyStubValue = "abc";
    auto rsp = setIdString(/*offset=*/3, /*count=*/2, {'d', '\0'});
    ASSERT_EQ(std::get<0>(rsp), ipmi::ccSuccess);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "abcd");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, MidStringTerminalTruncateAccepted)
{
    // A terminal write at 0 < offset < len truncates the tail and commits.
    ipmi::getDbusPropertyStubValue = "abcdef";
    auto rsp = setIdString(/*offset=*/2, /*count=*/2, {'x', '\0'});
    ASSERT_EQ(std::get<0>(rsp), ipmi::ccSuccess);
    EXPECT_EQ(responseLength(rsp), 4);
    EXPECT_EQ(ipmi::setDbusPropertyStubValue, "abx");
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, CountAboveMaxBytesRejected)
{
    std::vector<char> seventeen(17, 'x');
    auto rsp = setIdString(/*offset=*/0, /*count=*/17, seventeen);
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccParmOutOfRange);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, CountAtMaxBytesAccepted)
{
    std::vector<char> sixteen(15, 'x');
    sixteen.push_back('\0');
    auto rsp = setIdString(/*offset=*/0, /*count=*/16, sixteen);
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccSuccess);
    EXPECT_EQ(responseLength(rsp), 16);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, OffsetAboveMaxLenRejected)
{
    auto rsp = setIdString(/*offset=*/65, /*count=*/1, {'x'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccParmOutOfRange);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, OffsetAtMaxLenMinusCountRejected)
{
    // offset 63 + count 2 lands past the last legal byte.
    auto rsp = setIdString(/*offset=*/63, /*count=*/2, {'x', 'y'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccParmOutOfRange);
}

TEST_F(DcmiSetMgmtCtrlIdStrTest, OffsetPastCurrentHostnameRejected)
{
    ipmi::getDbusPropertyStubValue = "abc";
    auto rsp = setIdString(/*offset=*/10, /*count=*/2, {'x', '\0'});
    EXPECT_EQ(std::get<0>(rsp), ipmi::ccParmOutOfRange);
    EXPECT_TRUE(ipmi::setDbusPropertyStubValue.empty());
}

} // namespace
